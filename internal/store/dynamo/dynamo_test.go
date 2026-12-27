package dynamo_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/vettid/vettid-relay/internal/store"
	"github.com/vettid/vettid-relay/internal/store/dynamo"
	"github.com/vettid/vettid-relay/internal/store/storetest"
	"github.com/vettid/vettid-relay/internal/testutil/ddblocal"
	"github.com/vettid/vettid-relay/internal/testutil/fakes3"
)

var ctx = context.Background()

func pk(mb string) types.AttributeValue { return &types.AttributeValueMemberS{Value: "MB#" + mb} }

// Items removed behind the store's back (DynamoDB TTL) leave the counters
// high; a failing quota check recomputes them (once per interval).
func TestCountersRecoverFromTTLDeletes(t *testing.T) {
	db := ddblocal.Client(t)
	table := ddblocal.Table(t, db)
	c := storetest.NewClock()
	s, err := dynamo.New(dynamo.Config{Table: table, DB: db, S3: fakes3.New(t).Client(), Bucket: "b", Now: c.Now})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Register(ctx, "a", make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	lim := store.Limits{MailboxMaxMsgs: 2}
	m1, _ := s.Deposit(ctx, "a", "s", []byte("1"), time.Hour, lim)
	if _, err := s.Deposit(ctx, "a", "s", []byte("2"), time.Hour, lim); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Deposit(ctx, "a", "s", []byte("3"), time.Hour, lim); !errors.Is(err, store.ErrQuota) {
		t.Fatalf("full: %v", err)
	}
	// "TTL" deletes m1 without the store knowing.
	if _, err := db.DeleteItem(ctx, &dynamodb.DeleteItemInput{TableName: &table, Key: map[string]types.AttributeValue{
		"pk": pk("a"), "sk": &types.AttributeValueMemberS{Value: "M#" + m1.ID}}}); err != nil {
		t.Fatal(err)
	}
	// The reconcile that just ran (and found 2) gates the next one.
	if _, err := s.Deposit(ctx, "a", "s", []byte("3"), time.Hour, lim); !errors.Is(err, store.ErrQuota) {
		t.Fatalf("within the reconcile interval: %v", err)
	}
	c.Add(time.Minute)
	if _, err := s.Deposit(ctx, "a", "s", []byte("3"), time.Hour, lim); err != nil {
		t.Fatalf("after recompute: %v", err)
	}
}

// Collect deletes expired messages it walks past and releases their quota.
func TestCollectDropsExpired(t *testing.T) {
	db := ddblocal.Client(t)
	table := ddblocal.Table(t, db)
	c := storetest.NewClock()
	s, _ := dynamo.New(dynamo.Config{Table: table, DB: db, Now: c.Now})
	s.Register(ctx, "a", make([]byte, 32))
	for i := 0; i < 3; i++ {
		if _, err := s.Deposit(ctx, "a", "s", []byte("x"), time.Minute, store.Limits{}); err != nil {
			t.Fatal(err)
		}
	}
	c.Add(2 * time.Minute)
	if got, _, err := s.Collect(ctx, "a", 10, time.Minute); err != nil || len(got) != 0 {
		t.Fatal(got, err)
	}
	out, err := db.Query(ctx, &dynamodb.QueryInput{
		TableName: &table, KeyConditionExpression: aws.String("pk = :pk AND begins_with(sk, :m)"),
		ExpressionAttributeValues: map[string]types.AttributeValue{":pk": pk("a"), ":m": &types.AttributeValueMemberS{Value: "M#"}},
	})
	if err != nil || len(out.Items) != 0 {
		t.Fatalf("expired messages left: %d %v", len(out.Items), err)
	}
	// Counters were released: a 1-message cap admits a new deposit at once.
	if _, err := s.Deposit(ctx, "a", "s", []byte("x"), time.Minute, store.Limits{MailboxMaxMsgs: 1}); err != nil {
		t.Fatal(err)
	}
}

// A sender's share item has no TTL: it is deleted when it lists no blob,
// whether its blobs were deleted or expired and recounted.
func TestSenderItemsDoNotAccumulate(t *testing.T) {
	db := ddblocal.Client(t)
	table := ddblocal.Table(t, db)
	c := storetest.NewClock()
	s, err := dynamo.New(dynamo.Config{Table: table, DB: db, S3: fakes3.New(t).Client(), Bucket: "b", Now: c.Now})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Register(ctx, "a", make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	senderItems := func() int {
		out, err := db.Query(ctx, &dynamodb.QueryInput{
			TableName:                 aws.String(table),
			KeyConditionExpression:    aws.String("pk = :pk AND begins_with(sk, :p)"),
			ExpressionAttributeValues: map[string]types.AttributeValue{":pk": pk("a"), ":p": &types.AttributeValueMemberS{Value: "BS#"}},
			ConsistentRead:            aws.Bool(true),
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, it := range out.Items {
			if _, ok := it["ttl_s"]; ok {
				t.Fatal("a sender item has a TTL")
			}
		}
		return len(out.Items)
	}
	put := func(sender string, ttl time.Duration) store.BlobInfo {
		b, err := s.PutBlob(ctx, store.BlobPut{Mailbox: "a", Sender: sender, Size: 10, TTL: ttl, Limits: store.Limits{MailboxMaxBytes: 1 << 20},
			SenderMaxBytes: 1 << 20, SenderMaxBlobs: 16}, bytesReader(10))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	b1, b2 := put("s1", time.Hour), put("s1", time.Hour)
	put("s2", time.Minute)
	if n := senderItems(); n != 2 {
		t.Fatalf("%d sender items", n)
	}
	s.DeleteBlob(ctx, "a", b1.ID)
	if n := senderItems(); n != 2 {
		t.Fatalf("after one delete: %d", n)
	}
	s.DeleteBlob(ctx, "a", b2.ID)
	if n := senderItems(); n != 1 {
		t.Fatalf("s1's item outlived its blobs: %d", n)
	}
	// s2's blob expires; a recount of the mailbox removes it, and its
	// sender's item with it.
	c.Add(2 * time.Minute)
	if _, _, _, err := s.ListBlobs(ctx, "a", "", 10); err != nil { // a first page recounts
		t.Fatal(err)
	}
	if n := senderItems(); n != 0 {
		t.Fatalf("s2's item outlived its expired blob: %d", n)
	}
}

func bytesReader(n int) *bytes.Reader { return bytes.NewReader(make([]byte, n)) }

// racingDB is another collector winning lease writes: for the first lose
// lease writes, it leases the message itself and reports the conditional
// failure the store sees when another collector got there first.
type racingDB struct {
	dynamo.DB
	mu   sync.Mutex
	lose int
	take map[string]bool // lease items the other collector wins
	fail error           // when set, every lease write fails with it (not a lost race)
}

func (r *racingDB) PutItem(ctx context.Context, in *dynamodb.PutItemInput, opts ...func(*dynamodb.Options)) (*dynamodb.PutItemOutput, error) {
	sk, _ := in.Item["sk"].(*types.AttributeValueMemberS)
	r.mu.Lock()
	if fail := r.fail; fail != nil && sk != nil && strings.HasPrefix(sk.Value, "L#") {
		r.mu.Unlock()
		return nil, fail
	}
	steal := sk != nil && strings.HasPrefix(sk.Value, "L#") && (r.lose > 0 || r.take[sk.Value])
	if steal && r.lose > 0 {
		r.lose--
	}
	r.mu.Unlock()
	if !steal {
		return r.DB.PutItem(ctx, in, opts...)
	}
	theirs := *in
	theirs.Item = maps.Clone(in.Item)
	theirs.Item["by"] = &types.AttributeValueMemberB{Value: []byte("another collector")}
	theirs.ConditionExpression, theirs.ExpressionAttributeNames, theirs.ExpressionAttributeValues = nil, nil, nil
	if _, err := r.DB.PutItem(ctx, &theirs, opts...); err != nil {
		return nil, err
	}
	return nil, &types.ConditionalCheckFailedException{Message: aws.String("leased by another collector")}
}

func racingStore(t *testing.T, lose int) (*dynamo.Store, []string) {
	s, ids, _ := racingStoreDB(t, lose)
	return s, ids
}

func racingStoreDB(t *testing.T, lose int) (*dynamo.Store, []string, *racingDB) {
	t.Helper()
	db := ddblocal.Client(t)
	table := ddblocal.Table(t, db)
	r := &racingDB{DB: db}
	s, err := dynamo.New(dynamo.Config{Table: table, DB: r, S3: fakes3.New(t).Client(), Bucket: "b", Now: storetest.NewClock().Now})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Register(ctx, "a", make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for i := 0; i < 20; i++ {
		m, err := s.Deposit(ctx, "a", "s", []byte{byte(i)}, time.Hour, store.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, m.ID)
	}
	r.mu.Lock()
	r.lose = lose
	r.mu.Unlock()
	return s, ids, r
}

// A collect that loses every candidate to another collector, its walk cut
// at max, walks again and leases the messages past them, instead of
// answering empty.
func TestCollectRewalksAfterLosingAll(t *testing.T) {
	s, ids := racingStore(t, 3)
	got, _, err := s.Collect(ctx, "a", 3, time.Minute)
	if err != nil || len(got) != 3 {
		t.Fatalf("%d messages (%v)", len(got), err)
	}
	for i, m := range got {
		if m.ID != ids[3+i] {
			t.Fatalf("message %d is %s, want %s", i, m.ID, ids[3+i])
		}
	}
}

// One that keeps losing past its bound reports ErrContended, never an
// empty mailbox.
func TestCollectContended(t *testing.T) {
	s, _ := racingStore(t, 1000)
	got, next, err := s.Collect(ctx, "a", 3, time.Minute)
	if !errors.Is(err, store.ErrContended) || len(got) != 0 || !next.IsZero() {
		t.Fatalf("%d messages, next %v, err %v", len(got), next, err)
	}
}

// A lease write that fails for another reason than a lost race, with no
// lease won, is an error: never an empty answer, never ErrContended.
func TestCollectLeaseWriteError(t *testing.T) {
	s, _, r := racingStoreDB(t, 0)
	r.mu.Lock()
	r.fail = errors.New("throttled")
	r.mu.Unlock()
	got, _, err := s.Collect(ctx, "a", 3, time.Minute)
	if err == nil || errors.Is(err, store.ErrContended) || len(got) != 0 {
		t.Fatalf("%d messages, err %v", len(got), err)
	}
}

// leaseFaultDB makes the lease writes of one message fail.
type leaseFaultDB struct {
	dynamo.DB
	mu       sync.Mutex
	sk       string // the lease item whose writes fail
	fails    int    // how many of them
	applied  bool   // the write is made, only its answer is lost
	keep     bool   // deletes of leases fail too
	onDelete func() // called before the first delete of a lease
}

func (f *leaseFaultDB) PutItem(ctx context.Context, in *dynamodb.PutItemInput, opts ...func(*dynamodb.Options)) (*dynamodb.PutItemOutput, error) {
	sk, _ := in.Item["sk"].(*types.AttributeValueMemberS)
	f.mu.Lock()
	hit := sk != nil && sk.Value == f.sk && f.fails > 0
	if hit {
		f.fails--
	}
	applied := f.applied
	f.mu.Unlock()
	if !hit {
		return f.DB.PutItem(ctx, in, opts...)
	}
	if applied {
		if _, err := f.DB.PutItem(ctx, in, opts...); err != nil {
			return nil, err
		}
	}
	return nil, errors.New("no answer")
}

func (f *leaseFaultDB) DeleteItem(ctx context.Context, in *dynamodb.DeleteItemInput, opts ...func(*dynamodb.Options)) (*dynamodb.DeleteItemOutput, error) {
	if sk, _ := in.Key["sk"].(*types.AttributeValueMemberS); sk != nil && strings.HasPrefix(sk.Value, "L#") {
		f.mu.Lock()
		on, keep := f.onDelete, f.keep
		f.onDelete = nil
		f.mu.Unlock()
		if on != nil {
			on()
		}
		if keep {
			return nil, errors.New("no answer")
		}
	}
	return f.DB.DeleteItem(ctx, in, opts...)
}

// leaseFaultStore is a store with n messages in mailbox "a".
func leaseFaultStore(t *testing.T, n int) (*dynamo.Store, []string, *leaseFaultDB, *storetest.Clock) {
	t.Helper()
	db := ddblocal.Client(t)
	f := &leaseFaultDB{DB: db}
	c := storetest.NewClock()
	s, err := dynamo.New(dynamo.Config{Table: ddblocal.Table(t, db), DB: f, S3: fakes3.New(t).Client(), Bucket: "b", Now: c.Now})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Register(ctx, "a", make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for i := range n {
		m, err := s.Deposit(ctx, "a", "s", []byte{byte(i)}, time.Hour, store.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, m.ID)
	}
	return s, ids, f, c
}

func wantIDs(t *testing.T, got []store.Message, want []string) {
	t.Helper()
	var ids []string
	for _, m := range got {
		ids = append(ids, m.ID)
	}
	if !slices.Equal(ids, want) {
		t.Fatalf("got %v, want %v", ids, want)
	}
}

// One lease write of several that keeps failing fails the collect: the
// owner would take the others alone for all there is. The leases taken are
// given back, so that the next collect has every message at once.
func TestCollectOneLeaseFailsNoShortBatch(t *testing.T) {
	for _, applied := range []bool{false, true} {
		t.Run(fmt.Sprintf("applied=%v", applied), func(t *testing.T) {
			s, ids, f, _ := leaseFaultStore(t, 5)
			f.sk, f.fails, f.applied = "L#"+ids[2], 1000, applied
			got, next, err := s.Collect(ctx, "a", 10, time.Minute)
			if err == nil || errors.Is(err, store.ErrContended) || len(got) != 0 || !next.IsZero() {
				t.Fatalf("%d messages, next %v, err %v", len(got), next, err)
			}
			f.mu.Lock()
			f.fails = 0
			f.mu.Unlock()
			got, _, err = s.Collect(ctx, "a", 10, time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			wantIDs(t, got, ids)
		})
	}
}

// A lease write that fails once is repeated; when the first had been made
// and only its answer was lost, the repeat is this collect's own lease,
// not another collector's.
func TestCollectLeaseWriteRepeated(t *testing.T) {
	for _, applied := range []bool{false, true} {
		t.Run(fmt.Sprintf("applied=%v", applied), func(t *testing.T) {
			s, ids, f, _ := leaseFaultStore(t, 5)
			f.sk, f.fails, f.applied = "L#"+ids[2], 1, applied
			got, _, err := s.Collect(ctx, "a", 10, time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			wantIDs(t, got, ids)
		})
	}
}

// Leases that can't be given back end with the visibility timeout.
func TestCollectReleaseFails(t *testing.T) {
	s, ids, f, c := leaseFaultStore(t, 3)
	f.sk, f.fails, f.keep = "L#"+ids[1], 1000, true
	if got, _, err := s.Collect(ctx, "a", 10, time.Minute); err == nil {
		t.Fatalf("%d messages, no error", len(got))
	}
	f.mu.Lock()
	f.fails = 0
	f.mu.Unlock()
	c.Add(time.Minute + time.Second)
	got, _, err := s.Collect(ctx, "a", 10, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	wantIDs(t, got, ids)
}

// The leases are given back even if the caller has gone.
func TestCollectReleasesAfterCancel(t *testing.T) {
	s, ids, f, _ := leaseFaultStore(t, 3)
	f.sk, f.fails = "L#"+ids[1], 1000
	cctx, cancel := context.WithCancel(ctx)
	f.onDelete = cancel
	if got, _, err := s.Collect(cctx, "a", 10, time.Minute); err == nil {
		t.Fatalf("%d messages, no error", len(got))
	}
	f.mu.Lock()
	f.fails = 0
	f.mu.Unlock()
	got, _, err := s.Collect(ctx, "a", 10, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	wantIDs(t, got, ids)
}

// Giving back takes only this collect's leases: a lease that lapsed and
// was taken by another collector meanwhile stays the other's.
func TestCollectReleasesOnlyItsOwn(t *testing.T) {
	s, ids, f, c := leaseFaultStore(t, 3)
	f.sk, f.fails = "L#"+ids[1], 1000
	var theirs []store.Message
	f.onDelete = func() {
		f.mu.Lock()
		f.fails = 0
		f.mu.Unlock()
		c.Add(time.Minute + time.Second)
		theirs, _, _ = s.Collect(ctx, "a", 10, time.Minute)
	}
	if got, _, err := s.Collect(ctx, "a", 10, time.Minute); err == nil {
		t.Fatalf("%d messages, no error", len(got))
	}
	wantIDs(t, theirs, ids)
	if got, next, err := s.Collect(ctx, "a", 10, time.Minute); err != nil || len(got) != 0 || next.IsZero() {
		t.Fatalf("%d messages, next %v, err %v: the other collector's leases are gone", len(got), next, err)
	}
}

// A collect that loses some of its candidates, its walk cut at max, walks
// on for the rest instead of giving a short batch.
func TestCollectFillsUpAfterLosingSome(t *testing.T) {
	for _, lose := range []int{1, 2, 4, 7} {
		s, ids := racingStore(t, lose)
		got, _, err := s.Collect(ctx, "a", 3, time.Minute)
		if err != nil || len(got) != 3 {
			t.Fatalf("lose %d: %d messages (%v)", lose, len(got), err)
		}
		if !slices.IsSortedFunc(got, func(a, b store.Message) int { return strings.Compare(a.ID, b.ID) }) {
			t.Fatalf("lose %d: not in order", lose)
		}
		rest, _, err := s.Collect(ctx, "a", 100, time.Minute)
		if err != nil || len(rest) != len(ids)-3-lose {
			t.Fatalf("lose %d: then %d messages (%v), want %d", lose, len(rest), err, len(ids)-3-lose)
		}
	}
}

// taking makes another collector win the messages numbered in nums.
func (r *racingDB) taking(ids []string, nums ...int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.take = map[string]bool{}
	for _, n := range nums {
		r.take["L#"+ids[n]] = true
	}
}

// A collect that has some messages and then keeps losing gives them back
// with its ErrContended: they are there for the next collect at once.
func TestCollectContendedGivesBack(t *testing.T) {
	s, ids, r := racingStoreDB(t, 0)
	r.taking(ids, 1, 2, 3, 4, 5)
	got, next, err := s.Collect(ctx, "a", 2, time.Minute)
	if !errors.Is(err, store.ErrContended) || len(got) != 0 || !next.IsZero() {
		t.Fatalf("%d messages, next %v, err %v", len(got), next, err)
	}
	got, _, err = s.Collect(ctx, "a", 2, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	wantIDs(t, got, []string{ids[0], ids[6]})
}

// Only walks in a row without a message count towards ErrContended.
func TestCollectProgressResetsContended(t *testing.T) {
	s, ids, r := racingStoreDB(t, 0)
	r.taking(ids, 0, 1, 2, 3, 4, 5, 7, 8, 9, 10, 11, 12)
	got, _, err := s.Collect(ctx, "a", 3, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	wantIDs(t, got, []string{ids[6], ids[13], ids[14]})
}

// When another collector wins everything there is, the answer names the
// time its leases end, so that a waiting collector looks again then.
func TestCollectLostAllNamesNextTime(t *testing.T) {
	s, ids := racingStore(t, 20)
	got, next, err := s.Collect(ctx, "a", 100, time.Minute)
	now := storetest.NewClock().Now()
	if err != nil || len(got) != 0 || next.Before(now.Add(time.Minute)) || next.After(now.Add(time.Minute+5*time.Second)) {
		t.Fatalf("%d of %d messages, next %v (now %v), err %v", len(got), len(ids), next, now, err)
	}
}

// cancelDB fails every lease write and cancels the caller at the first.
type cancelDB struct {
	dynamo.DB
	cancel func()
}

func (d *cancelDB) PutItem(ctx context.Context, in *dynamodb.PutItemInput, opts ...func(*dynamodb.Options)) (*dynamodb.PutItemOutput, error) {
	if sk, _ := in.Item["sk"].(*types.AttributeValueMemberS); d.cancel != nil && sk != nil && strings.HasPrefix(sk.Value, "L#") {
		d.cancel()
		return nil, errors.New("no answer")
	}
	return d.DB.PutItem(ctx, in, opts...)
}

// A lease write that failed and can't be repeated, the caller gone, is not
// a lease won.
func TestCollectCanceledRepeatIsNoLease(t *testing.T) {
	db := ddblocal.Client(t)
	d := &cancelDB{DB: db}
	s, err := dynamo.New(dynamo.Config{Table: ddblocal.Table(t, db), DB: d, S3: fakes3.New(t).Client(), Bucket: "b", Now: storetest.NewClock().Now})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Register(ctx, "a", make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Deposit(ctx, "a", "s", []byte("x"), time.Hour, store.Limits{}); err != nil {
		t.Fatal(err)
	}
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	d.cancel = cancel
	if got, _, err := s.Collect(cctx, "a", 10, time.Minute); err == nil || len(got) != 0 {
		t.Fatalf("%d messages, err %v", len(got), err)
	}
}

// slowDB lets time pass before each query after the first.
type slowDB struct {
	dynamo.DB
	pass    func()
	queries int
}

func (d *slowDB) Query(ctx context.Context, in *dynamodb.QueryInput, opts ...func(*dynamodb.Options)) (*dynamodb.QueryOutput, error) {
	if d.queries++; d.queries > 1 {
		d.pass()
	}
	return d.DB.Query(ctx, in, opts...)
}

// A collect whose walks take so long that its first leases near their end
// gives them back and is tried again: it never holds one message twice.
func TestCollectSlowWalksNoMessageTwice(t *testing.T) {
	for _, step := range []time.Duration{10 * time.Second, 29 * time.Second, 31 * time.Second, 61 * time.Second} {
		db := ddblocal.Client(t)
		r := &racingDB{DB: db}
		c := storetest.NewClock()
		d := &slowDB{DB: r, pass: func() {}}
		s, err := dynamo.New(dynamo.Config{Table: ddblocal.Table(t, db), DB: d, S3: fakes3.New(t).Client(), Bucket: "b", Now: c.Now})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.Register(ctx, "a", make([]byte, 32)); err != nil {
			t.Fatal(err)
		}
		var ids []string
		for i := range 9 {
			m, err := s.Deposit(ctx, "a", "s", []byte{byte(i)}, time.Hour, store.Limits{})
			if err != nil {
				t.Fatal(err)
			}
			ids = append(ids, m.ID)
		}
		r.taking(ids, 1, 2, 4, 5)
		d.queries, d.pass = 0, func() { c.Add(step) }
		got, _, err := s.Collect(ctx, "a", 3, time.Minute)
		if err != nil && (!errors.Is(err, store.ErrContended) || len(got) != 0) {
			t.Fatalf("step %v: %d messages, err %v", step, len(got), err)
		}
		if err == nil && len(got) != 3 {
			t.Fatalf("step %v: a short batch of %d", step, len(got))
		}
		seen := map[string]bool{}
		for _, m := range got {
			if seen[m.ID] {
				t.Fatalf("step %v: %s twice", step, m.ID)
			}
			seen[m.ID] = true
		}
	}
}

// Nor when the first leases have ended just as the next walk begins,
// whatever the clock says at any other point: what a collect holds it
// never takes again.
func TestCollectLapsedLeaseNotTakenAgain(t *testing.T) {
	for jump := 1; jump <= 8; jump++ {
		db := ddblocal.Client(t)
		r := &racingDB{DB: db}
		c := storetest.NewClock()
		reads := 0 // of the clock, once armed; it jumps before the jump-th
		armed := false
		now := func() time.Time {
			if armed {
				if reads++; reads == jump {
					c.Add(61 * time.Second)
				}
			}
			return c.Now()
		}
		s, err := dynamo.New(dynamo.Config{Table: ddblocal.Table(t, db), DB: r, S3: fakes3.New(t).Client(), Bucket: "b", Now: now})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.Register(ctx, "a", make([]byte, 32)); err != nil {
			t.Fatal(err)
		}
		var ids []string
		for i := range 6 {
			m, err := s.Deposit(ctx, "a", "s", []byte{byte(i)}, time.Hour, store.Limits{})
			if err != nil {
				t.Fatal(err)
			}
			ids = append(ids, m.ID)
		}
		r.taking(ids, 1)
		armed = true
		got, _, err := s.Collect(ctx, "a", 2, time.Minute)
		if errors.Is(err, store.ErrContended) && len(got) == 0 {
			continue
		}
		if err != nil || len(got) != 2 || got[0].ID == got[1].ID {
			t.Fatalf("jump before clock read %d: %d messages %v, err %v", jump, len(got), got, err)
		}
	}
}

// Losing some near the end of the mailbox is a true short batch: nothing
// else is there to be leased.
func TestCollectShortWhenNothingElse(t *testing.T) {
	s, ids := racingStore(t, 2)
	got, _, err := s.Collect(ctx, "a", 100, time.Minute)
	if err != nil || len(got) != len(ids)-2 {
		t.Fatalf("%d messages (%v)", len(got), err)
	}
}

// A deletion repeated between a registration's read and its revive (the
// owner retrying a DELETE whose 204 was lost) raises the tombstone: the
// registration reads again and reports the raised time, which is the one
// deposits are checked against.
func TestRegisterRacingDeleteReportsRaisedNB(t *testing.T) {
	db := ddblocal.Client(t)
	table := ddblocal.Table(t, db)
	c := storetest.NewClock()
	s, err := dynamo.New(dynamo.Config{Table: table, DB: db, S3: fakes3.New(t).Client(), Bucket: "b", Now: c.Now})
	if err != nil {
		t.Fatal(err)
	}
	pub := make([]byte, 32)
	if _, _, err := s.Register(ctx, "a", pub); err != nil {
		t.Fatal(err)
	}
	nb1 := c.Now().Add(90 * time.Second)
	if _, err := s.DeleteMailbox(ctx, "a", pub, nb1, c.Now().Add(48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	nb2 := nb1.Add(30 * time.Second)
	once := false
	dynamo.SetBeforeRevive(s, func() {
		if once {
			return
		}
		once = true
		if _, err := s.DeleteMailbox(ctx, "a", pub, nb2, c.Now().Add(48*time.Hour)); err != nil {
			t.Error(err)
		}
	})
	created, got, err := s.Register(ctx, "a", pub)
	if err != nil || !created || !once {
		t.Fatalf("register: %v %v (hook ran: %v)", created, err, once)
	}
	mb, err := s.Mailbox(ctx, "a")
	if err != nil || !got.Equal(nb2.Truncate(time.Millisecond)) || !mb.TokensNotBefore.Equal(got) {
		t.Fatalf("reported %v, stored %v (want %v), %v", got, mb.TokensNotBefore, nb2, err)
	}
	old := store.Limits{TokenJTI: "t", TokenIssuedAt: nb1.Add(time.Second), TokenExpires: nb2.Add(time.Hour)}
	if _, err := s.Deposit(ctx, "a", "s", []byte("x"), time.Hour, old); !errors.Is(err, store.ErrRevoked) {
		t.Fatalf("a token between the two deletions: %v", err)
	}
}

// Without a stored lifetime mark (the relay always raises it at start),
// the store's own removals of a rotated mailbox fail closed rather than
// fall back to the start-time policy.
func TestMissingMarkFailsClosed(t *testing.T) {
	db := ddblocal.Client(t)
	table := ddblocal.Table(t, db)
	c := storetest.NewClock()
	s, err := dynamo.New(dynamo.Config{Table: table, DB: db, S3: fakes3.New(t).Client(), Bucket: "b", Now: c.Now})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.LifetimeMark(ctx); err == nil {
		t.Fatal("a missing mark read as a value")
	}
	if _, _, err := s.Register(ctx, "a", make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Rotate(ctx, "a", "b", append(make([]byte, 31), 2), c.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	c.Add(time.Hour + time.Minute)
	if _, _, err := s.Register(ctx, "a", make([]byte, 32)); err == nil {
		t.Fatal("a rotated mailbox was removed without a mark")
	}
}

// newMarked is a store on a fresh table with the mark raised, as at start.
func newMarked(t *testing.T) (*dynamo.Store, *storetest.Clock) {
	t.Helper()
	db := ddblocal.Client(t)
	c := storetest.NewClock()
	s, err := dynamo.New(dynamo.Config{Table: ddblocal.Table(t, db), DB: db, S3: fakes3.New(t).Client(), Bucket: "b", Now: c.Now})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.RaiseLifetimeMark(ctx, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	return s, c
}

func k(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

// held reports whether id's tombstone holds once until has passed and the
// sweep ran: the registration reports a not-before, and a token issued
// before it is refused.
func held(t *testing.T, s *dynamo.Store, c *storetest.Clock, id string, b byte, until time.Time) bool {
	t.Helper()
	c.Add(until.Sub(c.Now()) + 11*time.Minute)
	if _, err := s.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Register(ctx, id, k(b)); err != nil {
		t.Fatal(err)
	}
	mb, err := s.Mailbox(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if mb.TokensNotBefore.IsZero() {
		return false
	}
	_, err = s.Deposit(ctx, id, "s", []byte("x"), time.Hour, store.Limits{TokenJTI: "old", TokenIssuedAt: mb.TokensNotBefore.Add(-time.Hour), TokenExpires: c.Now().Add(time.Hour)})
	return errors.Is(err, store.ErrRevoked)
}

// A repeated deletion with a longer keep lands between Register's read
// and its revive: the revive's guard refuses the stale keep, the
// registration reads again, and the longer tombstone outlives a later
// short deletion.
func TestReviveGuardRace(t *testing.T) {
	s, c := newMarked(t)
	day := 24 * time.Hour
	if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteMailbox(ctx, "a", k(1), c.Now().Add(90*time.Second), c.Now().Add(10*day)); err != nil {
		t.Fatal(err)
	}
	long := c.Now().Add(1000 * day)
	once := true
	dynamo.SetBeforeRevive(s, func() {
		if once {
			once = false
			if _, err := s.DeleteMailbox(ctx, "a", k(1), c.Now().Add(90*time.Second), long); err != nil {
				t.Error(err)
			}
		}
	})
	if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
		t.Fatal(err)
	}
	dynamo.SetBeforeRevive(s, nil)
	short := c.Now().Add(time.Hour)
	if _, err := s.DeleteMailbox(ctx, "a", k(1), c.Now(), short); err != nil {
		t.Fatal(err)
	}
	if !held(t, s, c, "a", 1, c.Now().Add(500*day)) {
		t.Fatal("the longer tombstone raised during the revive was lost")
	}
}

// A repeated deletion of the rotation's successor id with a longer keep
// lands between Rotate's reads and its write: the successor's guard
// refuses the stale keep, Rotate reads again, and the longer tombstone
// outlives a later short deletion.
func TestRotateSuccessorGuardRace(t *testing.T) {
	s, c := newMarked(t)
	day := 24 * time.Hour
	if _, _, err := s.Register(ctx, "b", k(2)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteMailbox(ctx, "b", k(2), c.Now().Add(90*time.Second), c.Now().Add(10*day)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
		t.Fatal(err)
	}
	long := c.Now().Add(1000 * day)
	once := true
	dynamo.SetBeforeRotate(s, func() {
		if once {
			once = false
			if _, err := s.DeleteMailbox(ctx, "b", k(2), c.Now().Add(90*time.Second), long); err != nil {
				t.Error(err)
			}
		}
	})
	if _, err := s.Rotate(ctx, "a", "b", k(2), c.Now().Add(time.Hour)); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	dynamo.SetBeforeRotate(s, nil)
	short := c.Now().Add(time.Hour)
	if _, err := s.DeleteMailbox(ctx, "b", k(2), c.Now(), short); err != nil {
		t.Fatal(err)
	}
	if !held(t, s, c, "b", 2, c.Now().Add(500*day)) {
		t.Fatal("the longer tombstone raised during the rotation was lost")
	}
}

// Rotating onto another key's id is a collision, not retried away.
func TestRotateOntoAnotherKeyCollides(t *testing.T) {
	s, _ := newMarked(t)
	if _, _, err := s.Register(ctx, "b", k(3)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Rotate(ctx, "a", "b", k(2), time.Now().Add(time.Hour)); err == nil || !strings.Contains(err.Error(), "collision") {
		t.Fatalf("rotate onto another key's id: %v", err)
	}
}

// retire folds an earlier, longer tomb_keep into the gsk it sets.
func TestRetireFoldsTombKeep(t *testing.T) {
	s, c := newMarked(t)
	day := 24 * time.Hour
	if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
		t.Fatal(err)
	}
	long := c.Now().Add(1000 * day)
	if _, err := s.DeleteMailbox(ctx, "a", k(1), c.Now().Add(90*time.Second), long); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Rotate(ctx, "a", "b", k(2), c.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	c.Add(time.Hour + 11*time.Minute)
	if _, err := s.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if g := dynamo.AccountN(s, "a", "gsk"); g < long.UnixMilli() {
		t.Fatalf("retired with gsk %d, below the earlier tombstone %d", g, long.UnixMilli())
	}
}

// A deleted item whose gsk passed while its tomb_keep is still ahead (a
// state a deletion racing a re-registration can leave) isn't purged, and
// its tokens-not-before still refuses old tokens.
func TestSweepWaitsForTombKeep(t *testing.T) {
	s, c := newMarked(t)
	day := 24 * time.Hour
	if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteMailbox(ctx, "a", k(1), c.Now().Add(90*time.Second), c.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	dynamo.SetAccountN(s, "a", map[string]int64{"tomb_keep": c.Now().Add(1000 * day).UnixMilli()})
	if !held(t, s, c, "a", 1, c.Now().Add(500*day)) {
		t.Fatal("purged while tomb_keep was still ahead")
	}
}

// A repeated deletion with a longer keep (and a raised nb) commits between
// the sweep's read of an expired tombstone and its purge: neither the
// account nor the counters item goes, and an old token stays refused after
// a re-registration.
func TestSweepPurgeRace(t *testing.T) {
	s, c := newMarked(t)
	day := 24 * time.Hour
	if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteMailbox(ctx, "a", k(1), c.Now().Add(90*time.Second), c.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	c.Add(time.Hour + 11*time.Minute) // the tombstone is due
	once := true
	dynamo.SetBeforePurge(s, func() {
		if once {
			once = false
			if _, err := s.DeleteMailbox(ctx, "a", k(1), c.Now().Add(90*time.Second), c.Now().Add(1000*day)); err != nil {
				t.Error(err)
			}
		}
	})
	st, err := s.Sweep(ctx)
	if err != nil {
		t.Fatal(err)
	}
	dynamo.SetBeforePurge(s, nil)
	if st.Mailboxes != 0 {
		t.Fatalf("a refused purge counted as purged: %+v", st)
	}
	if !dynamo.StatsExists(s, "a") {
		t.Fatal("the refused purge still removed the counters item (and its nb)")
	}
	if !dynamo.AccountHas(s, "a", "deleted") || dynamo.AccountN(s, "a", "gsk") < c.Now().Add(999*day).UnixMilli() {
		t.Fatalf("after the refused purge: deleted %v, gsk %d", dynamo.AccountHas(s, "a", "deleted"), dynamo.AccountN(s, "a", "gsk"))
	}
	if !held(t, s, c, "a", 1, c.Now().Add(500*day)) {
		t.Fatal("the sweep purged a tombstone a deletion raised during it")
	}
}

// A tomb_keep raised between DeleteMailbox's read and its write: the
// deletion refuses (the owner retries) rather than store a gsk below it.
func TestMarkDeletedGuardRace(t *testing.T) {
	s, c := newMarked(t)
	day := 24 * time.Hour
	if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
		t.Fatal(err)
	}
	high := c.Now().Add(1000 * day).UnixMilli()
	dynamo.SetBeforeMark(s, func() { dynamo.SetAccountN(s, "a", map[string]int64{"tomb_keep": high}) })
	_, err := s.DeleteMailbox(ctx, "a", k(1), c.Now().Add(90*time.Second), c.Now().Add(time.Hour))
	dynamo.SetBeforeMark(s, nil)
	switch {
	case err != nil && !strings.Contains(err.Error(), "ConditionalCheckFailed"):
		t.Fatalf("the deletion failed, but not as the guard's refusal: %v", err)
	case err == nil && dynamo.AccountN(s, "a", "gsk") < high:
		t.Fatalf("deleted with gsk %d below the tomb_keep %d raised meanwhile", dynamo.AccountN(s, "a", "gsk"), high)
	}
}

// A successor whose tombstone keeps being raised: Rotate gives up after
// its attempts with its transaction error (not a nil one).
func TestRotateRetriesExhausted(t *testing.T) {
	s, c := newMarked(t)
	if _, _, err := s.Register(ctx, "b", k(2)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteMailbox(ctx, "b", k(2), c.Now().Add(90*time.Second), c.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
		t.Fatal(err)
	}
	g := c.Now().Add(2 * time.Hour).UnixMilli()
	dynamo.SetBeforeRotate(s, func() { g += 1000; dynamo.SetAccountN(s, "b", map[string]int64{"gsk": g}) })
	_, err := s.Rotate(ctx, "a", "b", k(2), c.Now().Add(time.Hour))
	dynamo.SetBeforeRotate(s, nil)
	if !errors.Is(err, store.ErrBusy) || !strings.Contains(err.Error(), "dynamo: rotate:") || strings.Contains(err.Error(), "%!") {
		t.Fatalf("rotate: %v", err)
	}
}

// A counters item without nb (a state an older race could leave) gets the
// kept nb back at a re-registration: old tokens are refused.
func TestReviveWritesNBToCounters(t *testing.T) {
	s, c := newMarked(t)
	if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteMailbox(ctx, "a", k(1), c.Now().Add(90*time.Second), c.Now().Add(1000*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	dynamo.RemoveStatsNB(s, "a")
	if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
		t.Fatal(err)
	}
	mb, err := s.Mailbox(ctx, "a")
	if err != nil || mb.TokensNotBefore.IsZero() {
		t.Fatalf("%+v %v", mb, err)
	}
	if _, err := s.Deposit(ctx, "a", "s", []byte("x"), time.Hour, store.Limits{TokenJTI: "old", TokenIssuedAt: mb.TokensNotBefore.Add(-time.Hour), TokenExpires: c.Now().Add(time.Hour)}); !errors.Is(err, store.ErrRevoked) {
		t.Fatalf("an old token after the revive: %v", err)
	}
}

// pastGrace leaves b (key 2) rotated away and past its grace, not swept.
func pastGrace(t *testing.T, s *dynamo.Store, c *storetest.Clock) {
	t.Helper()
	if _, _, err := s.Register(ctx, "b", k(2)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Rotate(ctx, "b", "x", k(3), c.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	c.Add(time.Hour + time.Minute)
	if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
		t.Fatal(err)
	}
}

// Rotating onto a same-key id past its grace keeps that removal's
// tombstone: a later short deletion doesn't end it early.
func TestRotatePastGraceKeepsRemoval(t *testing.T) {
	s, c := newMarked(t)
	pastGrace(t, s, c)
	_, removedKeep := store.DefaultTombstonePolicy.WithMark(time.Millisecond).Times(c.Now())
	if _, err := s.Rotate(ctx, "a", "b", k(2), c.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteMailbox(ctx, "b", k(2), c.Now().Add(90*time.Second), c.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if !held(t, s, c, "b", 2, removedKeep.Add(-time.Hour)) {
		t.Fatal("the removal's tombstone ended with the later short deletion")
	}
}

// A deletion raising the successor's nb between Rotate's read and its
// write (with a shorter keep) isn't undone: Rotate reads again.
func TestRotateKeepsRaisedNB(t *testing.T) {
	s, c := newMarked(t)
	if _, _, err := s.Register(ctx, "b", k(2)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteMailbox(ctx, "b", k(2), c.Now().Add(90*time.Second), c.Now().Add(1000*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
		t.Fatal(err)
	}
	c.Add(10 * time.Minute)
	raised := c.Now().Add(90 * time.Second)
	once := true
	dynamo.SetBeforeRotate(s, func() {
		if once {
			once = false
			if _, err := s.DeleteMailbox(ctx, "b", k(2), raised, c.Now().Add(time.Hour)); err != nil {
				t.Error(err)
			}
		}
	})
	got, err := s.Rotate(ctx, "a", "b", k(2), c.Now().Add(time.Hour))
	dynamo.SetBeforeRotate(s, nil)
	if err != nil {
		t.Fatal(err)
	}
	mb, err := s.Mailbox(ctx, "b")
	if err != nil {
		t.Fatal(err)
	}
	if mb.TokensNotBefore.Before(raised) {
		t.Fatalf("tokens-not-before %v, want at least the raised %v", mb.TokensNotBefore, raised)
	}
	// The answer is what the retry committed, not the first read.
	if !got.Equal(mb.TokensNotBefore) {
		t.Fatalf("Rotate returned %v, stored %v", got, mb.TokensNotBefore)
	}
	if _, err := s.Deposit(ctx, "b", "s", []byte("x"), time.Hour, store.Limits{TokenJTI: "mid", TokenIssuedAt: raised.Add(-time.Second), TokenExpires: c.Now().Add(time.Hour)}); !errors.Is(err, store.ErrRevoked) {
		t.Fatalf("a token issued before the raised not-before: %v", err)
	}
}

// dueTombstone registers id (key b), deletes it with a 1-hour keep and
// moves the clock until its tombstone is due for the sweep.
func dueTombstone(t *testing.T, s *dynamo.Store, c *storetest.Clock, id string, b byte) {
	t.Helper()
	if _, _, err := s.Register(ctx, id, k(b)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteMailbox(ctx, id, k(b), c.Now().Add(90*time.Second), c.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	c.Add(time.Hour + 11*time.Minute)
}

// fill gives a live mailbox contents a purge must not touch: a message
// and a denylist entry.
func fill(t *testing.T, s *dynamo.Store, c *storetest.Clock, id string) {
	t.Helper()
	if _, err := s.Deposit(ctx, id, "s", []byte("x"), time.Hour, store.Limits{TokenJTI: "m1", TokenIssuedAt: c.Now(), TokenExpires: c.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := s.AddDenylist(ctx, id, []store.DenyEntry{{Kind: "jti", Value: "J"}}, c.Now().Add(time.Hour), 10); err != nil {
		t.Fatal(err)
	}
}

// filled reports whether id still has what fill gave it.
func filled(t *testing.T, s *dynamo.Store, id string) bool {
	t.Helper()
	denied, err := s.IsDenied(ctx, id, "J", "")
	if err != nil {
		t.Fatal(err)
	}
	msgs, _, err := s.Collect(ctx, id, 10, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return denied && len(msgs) == 1
}

// The key registers again between the sweep's read of its expired
// tombstone and the purge, and the revived mailbox gets contents: the
// sweep leaves them (its revocation list above all) alone.
func TestSweepSparesRevivedMailbox(t *testing.T) {
	s, c := newMarked(t)
	dueTombstone(t, s, c, "a", 1)
	once := true
	dynamo.SetBeforePurge(s, func() {
		if once {
			once = false
			if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
				t.Fatal(err)
			}
			fill(t, s, c, "a")
		}
	})
	st, err := s.Sweep(ctx)
	dynamo.SetBeforePurge(s, nil)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mailboxes != 0 || !filled(t, s, "a") {
		t.Fatalf("the sweep purged the revived mailbox: %+v, contents kept %v", st, filled(t, s, "a"))
	}
}

// While the sweep purges a tombstone, neither a registration nor a
// rotation onto it revives it (each gives up and is retried); after the
// purge, both work.
func TestNoReviveDuringPurge(t *testing.T) {
	s, c := newMarked(t)
	dueTombstone(t, s, c, "a", 1)
	if _, _, err := s.Register(ctx, "x", k(3)); err != nil {
		t.Fatal(err)
	}
	once := true
	dynamo.SetDuringPurge(s, func() {
		if once {
			once = false
			if _, _, err := s.Register(ctx, "a", k(1)); !errors.Is(err, store.ErrBusy) {
				t.Errorf("a registration during the sweep's purge: %v, want ErrBusy", err)
			}
			if _, err := s.Rotate(ctx, "x", "a", k(1), c.Now().Add(time.Hour)); !errors.Is(err, store.ErrBusy) {
				t.Errorf("a rotation during the sweep's purge: %v, want ErrBusy", err)
			}
		}
	})
	st, err := s.Sweep(ctx)
	dynamo.SetDuringPurge(s, nil)
	if err != nil || st.Mailboxes != 1 {
		t.Fatalf("sweep: %+v %v", st, err)
	}
	if once {
		t.Fatal("the purge hook never ran")
	}
	if dynamo.StatsExists(s, "a") || dynamo.AccountHas(s, "a", "pub") {
		t.Fatal("the purge left the account or counters item")
	}
	if _, err := s.Rotate(ctx, "x", "a", k(1), c.Now().Add(time.Hour)); err != nil {
		t.Fatalf("rotation after the purge: %v", err)
	}
	fill(t, s, c, "a")
	if !filled(t, s, "a") {
		t.Fatal("the mailbox after the purge")
	}
}

// A registration waits for a deletion's purge in the same way.
func TestNoReviveDuringDeletionPurge(t *testing.T) {
	s, c := newMarked(t)
	if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
		t.Fatal(err)
	}
	once := true
	dynamo.SetDuringPurge(s, func() {
		if once {
			once = false
			if _, _, err := s.Register(ctx, "a", k(1)); err == nil {
				t.Error("a registration revived the mailbox its deletion is purging")
			}
		}
	})
	_, err := s.DeleteMailbox(ctx, "a", k(1), c.Now().Add(90*time.Second), c.Now().Add(time.Hour))
	dynamo.SetDuringPurge(s, nil)
	if err != nil {
		t.Fatal(err)
	}
	if once {
		t.Fatal("the purge hook never ran")
	}
	if dynamo.AccountHas(s, "a", "purge_by") {
		t.Fatal("the deletion left its fence")
	}
	if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
		t.Fatalf("registration after the deletion: %v", err)
	}
}

// A fence older than the lease (its purge died) is taken over; a fresh
// one is waited for.
func TestStaleFence(t *testing.T) {
	s, c := newMarked(t)
	for _, id := range []string{"a", "b", "d"} {
		if _, _, err := s.Register(ctx, id, k(1)); err != nil {
			t.Fatal(err)
		}
		if _, err := s.DeleteMailbox(ctx, id, k(1), c.Now().Add(90*time.Second), c.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	dynamo.SetFence(s, "a", c.Now().Add(-6*time.Minute))
	dynamo.SetFence(s, "b", c.Now().Add(-time.Minute))
	if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
		t.Fatalf("a dead purge's fence held a registration: %v", err)
	}
	if dynamo.AccountHas(s, "a", "purge_by") {
		t.Fatal("the revive left the fence")
	}
	if _, _, err := s.Register(ctx, "b", k(1)); err == nil {
		t.Fatal("a registration revived a mailbox under a live fence")
	}
	c.Add(5 * time.Minute)
	if _, _, err := s.Register(ctx, "b", k(1)); err != nil {
		t.Fatalf("the fence after its lease: %v", err)
	}
	// The sweep carries on a dead purge of a due tombstone.
	c.Add(time.Hour + 11*time.Minute)
	dynamo.SetFence(s, "d", c.Now().Add(-6*time.Minute))
	if st, err := s.Sweep(ctx); err != nil || st.Mailboxes != 1 || dynamo.AccountHas(s, "d", "pub") {
		t.Fatalf("the sweep after a dead purge: %+v %v", st, err)
	}
}

// Rotating onto a same-key id past its grace makes it a fresh mailbox,
// as a registration would: counters reset, version raised, no links of
// the mailbox it was, no fence left.
func TestRotateOntoPastGraceResets(t *testing.T) {
	s, c := newMarked(t)
	if _, _, err := s.Register(ctx, "b", k(2)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Deposit(ctx, "b", "s", []byte("x"), 3*time.Hour, store.Limits{TokenJTI: "m0", TokenIssuedAt: c.Now(), TokenExpires: c.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Rotate(ctx, "b", "x", k(3), c.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	v := dynamo.StatsN(s, "b", "v")
	if dynamo.StatsN(s, "b", "msgs") != 1 || !dynamo.AccountHas(s, "b", "successor") {
		t.Fatal("setup: b holds a message and names its successor")
	}
	c.Add(time.Hour + time.Minute)
	if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Rotate(ctx, "a", "b", k(2), c.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if n := dynamo.StatsN(s, "b", "msgs"); n != 0 {
		t.Fatalf("b's message count %d after its removal", n)
	}
	if dynamo.StatsN(s, "b", "v") <= v {
		t.Fatal("b's version not raised")
	}
	if dynamo.AccountHas(s, "b", "successor") || dynamo.AccountHas(s, "b", "purge_by") {
		t.Fatal("b keeps its old successor link or the fence")
	}
	if msgs, _, err := s.Collect(ctx, "b", 10, time.Minute); err != nil || len(msgs) != 0 {
		t.Fatalf("b's old messages: %d %v", len(msgs), err)
	}
}

// While the sweep retires a rotated-away mailbox past its grace, its key
// can't register it again; after the retire, it can, and the tombstone
// holds.
func TestNoReviveDuringRetire(t *testing.T) {
	s, c := newMarked(t)
	if _, _, err := s.Register(ctx, "b", k(2)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Rotate(ctx, "b", "x", k(3), c.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	c.Add(time.Hour + 11*time.Minute)
	once := true
	dynamo.SetDuringPurge(s, func() {
		if once {
			once = false
			if _, _, err := s.Register(ctx, "b", k(2)); err == nil {
				t.Error("a registration revived the mailbox the sweep is retiring")
			}
		}
	})
	st, err := s.Sweep(ctx)
	dynamo.SetDuringPurge(s, nil)
	if err != nil || st.Mailboxes != 1 || once {
		t.Fatalf("sweep: %+v %v (hook ran: %v)", st, err, !once)
	}
	if !dynamo.AccountHas(s, "b", "deleted") || dynamo.AccountHas(s, "b", "purge_by") {
		t.Fatal("after the retire: not a tombstone, or the fence left")
	}
	if _, _, err := s.Register(ctx, "b", k(2)); err != nil {
		t.Fatalf("registration after the retire: %v", err)
	}
}

// The successor was live at Rotate's read; before its write, the grace
// ends and a purge takes the fence. Rotate doesn't revive it under the
// purge: it reads again and waits (here, until it gives up).
func TestRotateWaitsForFenceTakenAfterRead(t *testing.T) {
	s, c := newMarked(t)
	if _, _, err := s.Register(ctx, "b", k(2)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Rotate(ctx, "b", "y", k(3), c.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Register(ctx, "x", k(1)); err != nil {
		t.Fatal(err)
	}
	once := true
	dynamo.SetBeforeRotate(s, func() {
		if once {
			once = false
			c.Add(time.Hour + 11*time.Minute)
			dynamo.SetFence(s, "b", c.Now())
		}
	})
	_, err := s.Rotate(ctx, "x", "b", k(2), c.Now().Add(2*time.Hour))
	dynamo.SetBeforeRotate(s, nil)
	if err == nil {
		t.Fatal("the rotation revived its successor under a purge's fence")
	}
	if dynamo.AccountN(s, "b", "purging") != c.Now().UnixMilli() {
		t.Fatal("the purge's fence was taken or removed")
	}
}

// takeover makes another purge take id's fence over while the current
// holder purges (as after the lease, with a holder that stalled).
func takeover(s *dynamo.Store, c *storetest.Clock, id string) {
	once := true
	dynamo.SetDuringPurge(s, func() {
		if once {
			once = false
			dynamo.SetFence(s, id, c.Now())
		}
	})
}

// A holder whose fence was taken over doesn't commit: not a revive, the
// sweep's removal of a tombstone, a retire, or a rotation onto a dead
// successor.
func TestNoCommitAfterTakeover(t *testing.T) {
	t.Run("revive", func(t *testing.T) {
		s, c := newMarked(t)
		if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
			t.Fatal(err)
		}
		if _, err := s.DeleteMailbox(ctx, "a", k(1), c.Now().Add(90*time.Second), c.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		takeover(s, c, "a")
		_, _, err := s.Register(ctx, "a", k(1))
		dynamo.SetDuringPurge(s, nil)
		if err == nil || !dynamo.AccountHas(s, "a", "deleted") {
			t.Fatalf("revived after its fence was taken over: %v", err)
		}
	})
	t.Run("sweep", func(t *testing.T) {
		s, c := newMarked(t)
		dueTombstone(t, s, c, "a", 1)
		takeover(s, c, "a")
		st, err := s.Sweep(ctx)
		dynamo.SetDuringPurge(s, nil)
		if err != nil || st.Mailboxes != 0 || !dynamo.AccountHas(s, "a", "pub") || !dynamo.StatsExists(s, "a") {
			t.Fatalf("removed the tombstone after its fence was taken over: %+v %v", st, err)
		}
	})
	t.Run("retire", func(t *testing.T) {
		s, c := newMarked(t)
		if _, _, err := s.Register(ctx, "b", k(2)); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Rotate(ctx, "b", "x", k(3), c.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		c.Add(time.Hour + 11*time.Minute)
		takeover(s, c, "b")
		st, err := s.Sweep(ctx)
		dynamo.SetDuringPurge(s, nil)
		if err != nil || st.Mailboxes != 0 || dynamo.AccountHas(s, "b", "deleted") {
			t.Fatalf("retired after its fence was taken over: %+v %v", st, err)
		}
	})
	t.Run("rotate", func(t *testing.T) {
		s, c := newMarked(t)
		if _, _, err := s.Register(ctx, "b", k(2)); err != nil {
			t.Fatal(err)
		}
		if _, err := s.DeleteMailbox(ctx, "b", k(2), c.Now().Add(90*time.Second), c.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
			t.Fatal(err)
		}
		takeover(s, c, "b")
		_, err := s.Rotate(ctx, "a", "b", k(2), c.Now().Add(time.Hour))
		dynamo.SetDuringPurge(s, nil)
		if err == nil || !dynamo.AccountHas(s, "b", "deleted") {
			t.Fatalf("rotated onto b after its fence was taken over: %v", err)
		}
	})
}

// A deletion whose mailbox another purge holds waits for it, and answers
// only once the mailbox is empty: while that purge (here, one that
// stopped) holds the fence, the deletion fails and keeps nothing it
// shouldn't; after the lease, a repeat empties it.
func TestDeletionWaitsForFence(t *testing.T) {
	s, c := newMarked(t)
	if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
		t.Fatal(err)
	}
	fill(t, s, c, "a")
	dynamo.SetBeforeMark(s, func() { dynamo.SetFence(s, "a", c.Now()) })
	_, err := s.DeleteMailbox(ctx, "a", k(1), c.Now().Add(90*time.Second), c.Now().Add(time.Hour))
	dynamo.SetBeforeMark(s, nil)
	if !errors.Is(err, store.ErrBusy) {
		t.Fatalf("the deletion under another's fence: %v, want ErrBusy (%d items left)", err, dynamo.ContentN(s, "a"))
	}
	if !dynamo.AccountHas(s, "a", "deleted") {
		t.Fatal("the deletion didn't tombstone the mailbox first")
	}
	c.Add(6 * time.Minute)
	if _, err := s.DeleteMailbox(ctx, "a", k(1), c.Now().Add(90*time.Second), c.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if n := dynamo.ContentN(s, "a"); n != 0 {
		t.Fatalf("%d items left after the repeat", n)
	}
}

// Two registrations of a deleted key: the second revives and fills the
// mailbox between the first's read and its fence. The first's fence
// requires the mailbox still dead, so it purges nothing of it.
func TestConcurrentRegisters(t *testing.T) {
	s, c := newMarked(t)
	if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteMailbox(ctx, "a", k(1), c.Now().Add(90*time.Second), c.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	c.Add(2 * time.Minute)
	once := true
	dynamo.SetBeforeRevive(s, func() {
		if once {
			once = false
			if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
				t.Fatal(err)
			}
			fill(t, s, c, "a")
		}
	})
	_, _, err := s.Register(ctx, "a", k(1))
	dynamo.SetBeforeRevive(s, nil)
	if err != nil || once {
		t.Fatalf("register: %v (hook ran: %v)", err, !once)
	}
	if !filled(t, s, "a") {
		t.Fatal("the slower registration purged the mailbox the other revived")
	}
}

// A rotation onto a deleted id whose key registers again (and fills it)
// between the rotation's reads and its fence: the rotation purges nothing
// of the live mailbox.
func TestRotateOntoRevivedSuccessor(t *testing.T) {
	s, c := newMarked(t)
	if _, _, err := s.Register(ctx, "b", k(2)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteMailbox(ctx, "b", k(2), c.Now().Add(90*time.Second), c.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	c.Add(2 * time.Minute)
	if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
		t.Fatal(err)
	}
	once := true
	dynamo.SetBeforeRotate(s, func() {
		if once {
			once = false
			if _, _, err := s.Register(ctx, "b", k(2)); err != nil {
				t.Fatal(err)
			}
			fill(t, s, c, "b")
		}
	})
	_, err := s.Rotate(ctx, "a", "b", k(2), c.Now().Add(time.Hour))
	dynamo.SetBeforeRotate(s, nil)
	if err != nil || once {
		t.Fatalf("rotate: %v (hook ran: %v)", err, !once)
	}
	if !filled(t, s, "b") {
		t.Fatal("the rotation purged the successor its key revived")
	}
}

// The key of a rotated-away mailbox past its grace registers it again
// (and fills it) between the sweep's read and the retire's fence: the
// retire purges nothing of it.
func TestSweepSparesRevivedRetire(t *testing.T) {
	s, c := newMarked(t)
	if _, _, err := s.Register(ctx, "b", k(2)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Rotate(ctx, "b", "x", k(3), c.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	c.Add(time.Hour + 11*time.Minute)
	once := true
	dynamo.SetBeforePurge(s, func() {
		if once {
			once = false
			if _, _, err := s.Register(ctx, "b", k(2)); err != nil {
				t.Fatal(err)
			}
			c.Add(2 * time.Minute) // past the not-before the removal set
			fill(t, s, c, "b")
		}
	})
	st, err := s.Sweep(ctx)
	dynamo.SetBeforePurge(s, nil)
	if err != nil || st.Mailboxes != 0 || once {
		t.Fatalf("sweep: %+v %v (hook ran: %v)", st, err, !once)
	}
	if !filled(t, s, "b") {
		t.Fatal("the retire purged the mailbox its key revived")
	}
}

// The key registers again (and fills the mailbox) between a deletion's
// mark and its fence: the deletion purges nothing of the live mailbox.
func TestDeletionSparesReRegistration(t *testing.T) {
	s, c := newMarked(t)
	if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
		t.Fatal(err)
	}
	once := true
	dynamo.SetAfterMark(s, func() {
		if once {
			once = false
			c.Add(2 * time.Minute)
			if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
				t.Fatal(err)
			}
			fill(t, s, c, "a")
		}
	})
	_, err := s.DeleteMailbox(ctx, "a", k(1), c.Now().Add(90*time.Second), c.Now().Add(time.Hour))
	dynamo.SetAfterMark(s, nil)
	if err != nil || once {
		t.Fatalf("delete: %v (hook ran: %v)", err, !once)
	}
	if !filled(t, s, "a") {
		t.Fatal("the deletion purged the mailbox its key registered again")
	}
}

// A rotation onto a dead successor under another purge's fence waits and
// retries; once that purge lets go, it goes through.
func TestRotateRetriesThroughFence(t *testing.T) {
	s, c := newMarked(t)
	if _, _, err := s.Register(ctx, "b", k(2)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteMailbox(ctx, "b", k(2), c.Now().Add(90*time.Second), c.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
		t.Fatal(err)
	}
	dynamo.SetFence(s, "b", c.Now())
	n := 0
	dynamo.SetBeforeRotate(s, func() {
		if n++; n == 3 {
			dynamo.ClearFence(s, "b")
		}
	})
	_, err := s.Rotate(ctx, "a", "b", k(2), c.Now().Add(time.Hour))
	dynamo.SetBeforeRotate(s, nil)
	if err != nil || n < 3 {
		t.Fatalf("rotate: %v after %d tries", err, n)
	}
}

// A purge whose fence was taken over (it stalled past the lease) and
// whose mailbox was revived and filled meanwhile deletes none of the new
// contents, however it got there: each batch requires the fence.
func TestPurgeStopsWhenFenceLost(t *testing.T) {
	s, c := newMarked(t)
	var blob string
	if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
		t.Fatal(err)
	}
	once := true
	dynamo.SetDuringPurge(s, func() {
		if once {
			once = false
			// The deletion's purge stalls past its lease; a registration
			// takes the fence over, revives and fills the mailbox.
			c.Add(6 * time.Minute)
			if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
				t.Fatal(err)
			}
			fill(t, s, c, "a")
			b, err := s.PutBlob(ctx, store.BlobPut{Mailbox: "a", Size: 4, TTL: time.Hour,
				Limits: store.Limits{TokenJTI: "b1", TokenIssuedAt: c.Now(), TokenExpires: c.Now().Add(time.Hour)}}, bytes.NewReader([]byte("blob")))
			if err != nil {
				t.Fatal(err)
			}
			blob = b.ID
		}
	})
	_, err := s.DeleteMailbox(ctx, "a", k(1), c.Now().Add(90*time.Second), c.Now().Add(time.Hour))
	dynamo.SetDuringPurge(s, nil)
	if err != nil || once {
		t.Fatalf("delete: %v (hook ran: %v)", err, !once)
	}
	if !filled(t, s, "a") || dynamo.StatsN(s, "a", "msgs") != 1 {
		t.Fatalf("the stalled purge deleted the revived mailbox's contents or counters (msgs %d)", dynamo.StatsN(s, "a", "msgs"))
	}
	// Nor a blob's body (its item and body both stay).
	_, body, err := s.OpenBlob(ctx, "a", blob)
	if err != nil {
		t.Fatalf("the revived mailbox's blob: %v", err)
	}
	got, err := io.ReadAll(body)
	body.Close()
	if err != nil || string(got) != "blob" {
		t.Fatalf("the revived mailbox's blob body: %q %v", got, err)
	}
}

// The fence is taken over after a deletion's purge and before its
// counters reset; the key registers again and fills the mailbox. The
// reset requires the fence: the revived counters stay.
func TestCountersResetNeedsFence(t *testing.T) {
	s, c := newMarked(t)
	if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
		t.Fatal(err)
	}
	once := true
	dynamo.SetAfterPurge(s, func() {
		if once {
			once = false
			c.Add(6 * time.Minute)
			if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
				t.Fatal(err)
			}
			fill(t, s, c, "a")
		}
	})
	_, err := s.DeleteMailbox(ctx, "a", k(1), c.Now().Add(90*time.Second), c.Now().Add(time.Hour))
	dynamo.SetAfterPurge(s, nil)
	if err != nil || once {
		t.Fatalf("delete: %v (hook ran: %v)", err, !once)
	}
	if n := dynamo.StatsN(s, "a", "msgs"); n != 1 {
		t.Fatalf("the revived mailbox's message count is %d after the deletion's reset", n)
	}
}

// A revive whose commit is refused (the nb raised during its purge) gives
// its fence back, so its retry goes through.
func TestReviveUnfencesAfterRefusedCommit(t *testing.T) {
	s, c := newMarked(t)
	if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteMailbox(ctx, "a", k(1), c.Now().Add(90*time.Second), c.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	once := true
	dynamo.SetDuringPurge(s, func() {
		if once {
			once = false
			dynamo.SetAccountN(s, "a", map[string]int64{"nb": c.Now().Add(time.Hour).UnixMilli()})
		}
	})
	_, nb, err := s.Register(ctx, "a", k(1))
	dynamo.SetDuringPurge(s, nil)
	if err != nil || once || nb.UnixMilli() != c.Now().Add(time.Hour).UnixMilli() {
		t.Fatalf("register: %v, nb %v (hook ran: %v)", err, nb, !once)
	}
	if dynamo.AccountHas(s, "a", "purge_by") {
		t.Fatal("the revive left a fence")
	}
}

// A purge cut short by its budget gives the fence back; the deletion
// reports the mailbox (it is dead) and fails, and a repeat empties it.
func TestPurgeBudget(t *testing.T) {
	s, c := newMarked(t)
	if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
		t.Fatal(err)
	}
	fill(t, s, c, "a")
	dynamo.SetPurgeBudget(s, time.Nanosecond)
	ids, err := s.DeleteMailbox(ctx, "a", k(1), c.Now().Add(90*time.Second), c.Now().Add(time.Hour))
	dynamo.SetPurgeBudget(s, 0)
	if err == nil || len(ids) != 1 || ids[0] != "a" {
		t.Fatalf("a deletion cut short: %v %v", ids, err)
	}
	if dynamo.AccountHas(s, "a", "purge_by") {
		t.Fatal("the purge cut short left its fence")
	}
	if _, err := s.Mailbox(ctx, "a"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the mailbox after a deletion cut short: %v", err)
	}
	if ids, err := s.DeleteMailbox(ctx, "a", k(1), c.Now().Add(90*time.Second), c.Now().Add(time.Hour)); err != nil || len(ids) != 0 {
		t.Fatalf("the repeat: %v %v", ids, err)
	}
	if n := dynamo.ContentN(s, "a"); n != 0 {
		t.Fatalf("%d items left after the repeat", n)
	}
}

// A deletion whose purge fails after its mark still reaches the
// predecessors (reported, and dead); a repeat reaches them again.
func TestDeletionFailureKeepsPredecessors(t *testing.T) {
	s, c := newMarked(t)
	if _, _, err := s.Register(ctx, "p", k(1)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Rotate(ctx, "p", "b", k(2), c.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	dynamo.SetPurgeBudget(s, time.Nanosecond)
	ids, err := s.DeleteMailbox(ctx, "b", k(2), c.Now().Add(90*time.Second), c.Now().Add(time.Hour))
	dynamo.SetPurgeBudget(s, 0)
	if err == nil || len(ids) != 2 {
		t.Fatalf("a deletion cut short: %v %v", ids, err)
	}
	if _, err := s.Mailbox(ctx, "p"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the predecessor after a deletion cut short: %v", err)
	}
	if got := dynamo.AccountSS(s, "b", "preds"); len(got) != 1 || got[0] != "p" {
		t.Fatalf("the tombstone's preds: %v", got)
	}
	if _, err := s.DeleteMailbox(ctx, "b", k(2), c.Now().Add(90*time.Second), c.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
}

// A rotation onto a successor past its grace replaces its preds (the
// mailboxes rotated into what it was) with the rotation's own.
func TestRotateReplacesPreds(t *testing.T) {
	s, c := newMarked(t)
	if _, _, err := s.Register(ctx, "p", k(2)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Rotate(ctx, "p", "b", k(2), c.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Rotate(ctx, "b", "x", k(3), c.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	c.Add(time.Hour + time.Minute)
	if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Rotate(ctx, "a", "b", k(2), c.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got := dynamo.AccountSS(s, "b", "preds"); len(got) != 1 || got[0] != "a" {
		t.Fatalf("b's preds: %v", got)
	}
}

// A purge larger than one transaction empties the whole mailbox.
func TestLargePurge(t *testing.T) {
	s, c := newMarked(t)
	if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
		t.Fatal(err)
	}
	for i := range 150 {
		if _, err := s.Deposit(ctx, "a", "s", []byte("x"), time.Hour, store.Limits{TokenJTI: fmt.Sprint("m", i), TokenIssuedAt: c.Now(), TokenExpires: c.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.DeleteMailbox(ctx, "a", k(1), c.Now().Add(90*time.Second), c.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if n := dynamo.ContentN(s, "a"); n != 0 {
		t.Fatalf("%d items left", n)
	}
}

// flakyDB wraps the DynamoDB client to inject what DynamoDB Local doesn't
// produce: a single-item write refused for a transaction in flight, and a
// fence write that applied but whose answer was lost.
type flakyDB struct {
	dynamo.DB
	mu             sync.Mutex
	putConflicts   int    // PutItem: TransactionConflictException this many times
	fenceConflicts int    // the fence's UpdateItem: the same
	lostFence      bool   // the next fence write applies, then errors
	unfenceConfl   int    // the unfence's UpdateItem: TransactionConflictException this many times
	txConflicts    int    // TransactWriteItems: cancelled for a conflict this many times
	txCode         string // the cancellation reason txConflicts uses ("": TransactionConflict)
	delConflicts   int    // DeleteItem: TransactionConflictException this many times
	missConflicts  int    // a code claim's miss update: the same
}

func (f *flakyDB) DeleteItem(ctx context.Context, in *dynamodb.DeleteItemInput, o ...func(*dynamodb.Options)) (*dynamodb.DeleteItemOutput, error) {
	if f.take(&f.delConflicts) {
		return nil, conflict()
	}
	return f.DB.DeleteItem(ctx, in, o...)
}

func (f *flakyDB) TransactWriteItems(ctx context.Context, in *dynamodb.TransactWriteItemsInput, o ...func(*dynamodb.Options)) (*dynamodb.TransactWriteItemsOutput, error) {
	if f.take(&f.txConflicts) {
		r := make([]types.CancellationReason, len(in.TransactItems))
		for i := range r {
			r[i].Code = aws.String("TransactionConflict")
			if f.txCode != "" {
				r[i].Code = aws.String(f.txCode)
			}
		}
		return nil, &types.TransactionCanceledException{Message: aws.String("cancelled"), CancellationReasons: r}
	}
	return f.DB.TransactWriteItems(ctx, in, o...)
}

func (f *flakyDB) take(n *int) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if *n > 0 {
		*n--
		return true
	}
	return false
}

func conflict() error {
	return &types.TransactionConflictException{Message: aws.String("transaction in progress")}
}

func (f *flakyDB) PutItem(ctx context.Context, in *dynamodb.PutItemInput, o ...func(*dynamodb.Options)) (*dynamodb.PutItemOutput, error) {
	if f.take(&f.putConflicts) {
		return nil, conflict()
	}
	return f.DB.PutItem(ctx, in, o...)
}

func (f *flakyDB) UpdateItem(ctx context.Context, in *dynamodb.UpdateItemInput, o ...func(*dynamodb.Options)) (*dynamodb.UpdateItemOutput, error) {
	isFence := in.UpdateExpression != nil && strings.HasPrefix(*in.UpdateExpression, "SET purging")
	if isFence && f.take(&f.fenceConflicts) {
		return nil, conflict()
	}
	if in.UpdateExpression != nil && *in.UpdateExpression == "REMOVE purging, purge_by" && f.take(&f.unfenceConfl) {
		return nil, conflict()
	}
	if in.UpdateExpression != nil && *in.UpdateExpression == "ADD miss :one" && f.take(&f.missConflicts) {
		return nil, conflict()
	}
	out, err := f.DB.UpdateItem(ctx, in, o...)
	f.mu.Lock()
	lost := isFence && err == nil && f.lostFence
	if lost {
		f.lostFence = false
	}
	f.mu.Unlock()
	if lost {
		return nil, errors.New("connection reset (the write applied)")
	}
	return out, err
}

// newFlaky is newMarked over a flakyDB.
func newFlaky(t *testing.T) (*dynamo.Store, *storetest.Clock, *flakyDB) {
	t.Helper()
	db := ddblocal.Client(t)
	f := &flakyDB{DB: db}
	c := storetest.NewClock()
	s, err := dynamo.New(dynamo.Config{Table: ddblocal.Table(t, db), DB: f, S3: fakes3.New(t).Client(), Bucket: "b", Now: c.Now})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.RaiseLifetimeMark(ctx, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	return s, c, f
}

// A single-item write that meets a purge's transaction on the account
// item (TransactionConflictException) is retried, not an error: the
// registration's put, and the fence.
func TestTxConflictIsRetried(t *testing.T) {
	s, c, f := newFlaky(t)
	f.putConflicts = 2
	if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
		t.Fatalf("a registration meeting a transaction: %v", err)
	}
	if _, err := s.Mailbox(ctx, "a"); err != nil || f.putConflicts != 0 {
		t.Fatalf("after the conflicted registration: %v, %d conflicts unused", err, f.putConflicts)
	}
	if _, err := s.DeleteMailbox(ctx, "a", k(1), c.Now().Add(90*time.Second), c.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	c.Add(2 * time.Minute)
	f.fenceConflicts = 2
	if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
		t.Fatalf("a revive whose fence met a transaction: %v", err)
	}
	if _, err := s.Mailbox(ctx, "a"); err != nil || f.fenceConflicts != 0 {
		t.Fatalf("after the conflicted revive: %v, %d conflicts unused", err, f.fenceConflicts)
	}
}

// A fence write that applied but whose answer was lost is given back: the
// key isn't kept waiting for the lease.
func TestLostFenceWriteUnfenced(t *testing.T) {
	s, c, f := newFlaky(t)
	if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteMailbox(ctx, "a", k(1), c.Now().Add(90*time.Second), c.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	c.Add(2 * time.Minute)
	f.lostFence = true
	if _, _, err := s.Register(ctx, "a", k(1)); err == nil {
		t.Fatal("the lost answer wasn't reported")
	}
	if dynamo.AccountHas(s, "a", "purge_by") {
		t.Fatal("the fence was left behind")
	}
	if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
		t.Fatalf("the next registration: %v", err)
	}
}

// A deletion whose purge loses its fence (during the purge, or before
// its counters reset) to another purge that keeps it doesn't answer done:
// it waits, then answers ErrBusy.
func TestDeletionLostFenceNotDone(t *testing.T) {
	for _, during := range []bool{true, false} {
		s, c := newMarked(t)
		if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
			t.Fatal(err)
		}
		take := func() { dynamo.SetFence(s, "a", c.Now()) }
		if during {
			dynamo.SetDuringPurge(s, take)
		} else {
			dynamo.SetAfterPurge(s, take)
		}
		ids, err := s.DeleteMailbox(ctx, "a", k(1), c.Now().Add(90*time.Second), c.Now().Add(time.Hour))
		dynamo.SetDuringPurge(s, nil)
		dynamo.SetAfterPurge(s, nil)
		if !errors.Is(err, store.ErrBusy) || len(ids) != 1 {
			t.Fatalf("during %v: a deletion whose fence was taken: %v %v, want [a] and ErrBusy", during, ids, err)
		}
	}
}

// The counters reset doesn't make a counters item the sweep removed.
func TestCountersResetKeepsRemovedItem(t *testing.T) {
	s, c := newMarked(t)
	if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
		t.Fatal(err)
	}
	dynamo.SetAfterPurge(s, func() { dynamo.DeleteStats(s, "a") })
	_, err := s.DeleteMailbox(ctx, "a", k(1), c.Now().Add(90*time.Second), c.Now().Add(time.Hour))
	dynamo.SetAfterPurge(s, nil)
	if err != nil {
		t.Fatal(err)
	}
	if dynamo.StatsExists(s, "a") {
		t.Fatal("the counters reset made the removed counters item again")
	}
}

// A revive or a rotation whose purge lost its fence mid-way (b, rotated
// away and past its grace, still holds a message to delete) reads again,
// waits for the other purge, and goes through once it lets go.
func TestReReadAfterFenceLost(t *testing.T) {
	for _, rotate := range []bool{false, true} {
		s, c := newMarked(t)
		if _, _, err := s.Register(ctx, "b", k(2)); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Deposit(ctx, "b", "s", []byte("x"), 3*time.Hour, store.Limits{TokenJTI: "m0", TokenIssuedAt: c.Now(), TokenExpires: c.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Rotate(ctx, "b", "x", k(3), c.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		c.Add(time.Hour + time.Minute) // b past its grace, not swept
		if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
			t.Fatal(err)
		}
		once := true
		dynamo.SetDuringPurge(s, func() {
			if once {
				once = false
				dynamo.SetFence(s, "b", c.Now())
			}
		})
		n := 0
		release := func() {
			if n++; n == 3 {
				dynamo.ClearFence(s, "b")
			}
		}
		var err error
		if rotate {
			dynamo.SetBeforeRotate(s, release)
			_, err = s.Rotate(ctx, "a", "b", k(2), c.Now().Add(time.Hour))
		} else {
			dynamo.SetBeforeRevive(s, release)
			_, _, err = s.Register(ctx, "b", k(2))
		}
		dynamo.SetDuringPurge(s, nil)
		dynamo.SetBeforeRotate(s, nil)
		dynamo.SetBeforeRevive(s, nil)
		if err != nil || once || n < 3 {
			t.Fatalf("rotate %v: %v after %d tries (fence taken: %v)", rotate, err, n, !once)
		}
	}
}

// One due mailbox's failed purge doesn't stop the sweep: the other is
// purged, and the error counts the failures without naming a mailbox.
func TestSweepGoesOnPastAFailure(t *testing.T) {
	s, c := newMarked(t)
	for _, id := range []string{"mbx-one", "mbx-two"} {
		if _, _, err := s.Register(ctx, id, k(1)); err != nil {
			t.Fatal(err)
		}
		if _, err := s.DeleteMailbox(ctx, id, k(1), c.Now().Add(90*time.Second), c.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	c.Add(time.Hour + 11*time.Minute)
	n := 0
	dynamo.SetBeforePurge(s, func() {
		n++
		if n == 1 {
			dynamo.SetPurgeBudget(s, time.Nanosecond)
		} else {
			dynamo.SetPurgeBudget(s, 0)
		}
	})
	st, err := s.Sweep(ctx)
	dynamo.SetBeforePurge(s, nil)
	dynamo.SetPurgeBudget(s, 0)
	if err == nil || st.Mailboxes != 1 || n != 2 {
		t.Fatalf("sweep: %+v %v after %d purges", st, err, n)
	}
	if msg := err.Error(); !strings.Contains(msg, "1 of 2") || strings.Contains(msg, "mbx-") {
		t.Fatalf("the sweep's error: %q", msg)
	}
}

// An unfence that meets a transaction in flight is retried: the deletion
// leaves no fence behind.
func TestUnfenceRetriesConflict(t *testing.T) {
	s, c, f := newFlaky(t)
	if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
		t.Fatal(err)
	}
	f.unfenceConfl = 2
	if _, err := s.DeleteMailbox(ctx, "a", k(1), c.Now().Add(90*time.Second), c.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if dynamo.AccountHas(s, "a", "purge_by") || f.unfenceConfl != 0 {
		t.Fatalf("after the deletion: fence left %v, %d conflicts unused", dynamo.AccountHas(s, "a", "purge_by"), f.unfenceConfl)
	}
}

// switchS3 is the fake S3 until down is set, then a client whose
// endpoint is closed: every call fails at the transport, with the
// request's URL in the SDK's error text.
type switchS3 struct {
	up, dead *s3.Client
	down     atomic.Bool
}

func (x *switchS3) c() *s3.Client {
	if x.down.Load() {
		return x.dead
	}
	return x.up
}

func (x *switchS3) PutObject(ctx context.Context, in *s3.PutObjectInput, o ...func(*s3.Options)) (*s3.PutObjectOutput, error) {
	return x.c().PutObject(ctx, in, o...)
}

func (x *switchS3) GetObject(ctx context.Context, in *s3.GetObjectInput, o ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	return x.c().GetObject(ctx, in, o...)
}

func (x *switchS3) DeleteObject(ctx context.Context, in *s3.DeleteObjectInput, o ...func(*s3.Options)) (*s3.DeleteObjectOutput, error) {
	return x.c().DeleteObject(ctx, in, o...)
}

// deadEndpoint is the URL of a server that has stopped.
func deadEndpoint() string {
	ts := httptest.NewServer(http.NotFoundHandler())
	u := ts.URL
	ts.Close()
	return u
}

// A transport failure of the blob store reaches the store's errors (and
// so the logs) without the mailbox or blob id its URL holds: a deletion,
// a blob read, the sweep's retire. Likewise a DynamoDB transport failure.
func TestTransportErrorsNameNoMailbox(t *testing.T) {
	db := ddblocal.Client(t)
	dead := s3.New(s3.Options{Region: "us-east-1", BaseEndpoint: aws.String(deadEndpoint()), UsePathStyle: true,
		Credentials: aws.AnonymousCredentials{}, RetryMaxAttempts: 1})
	sw := &switchS3{up: fakes3.New(t).Client(), dead: dead}
	c := storetest.NewClock()
	s, err := dynamo.New(dynamo.Config{Table: ddblocal.Table(t, db), DB: db, S3: sw, Bucket: "b", Now: c.Now})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.RaiseLifetimeMark(ctx, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	ids := []string{"MBXMARKERdel", "MBXMARKERget", "MBXMARKERret"}
	blobs := map[string]string{}
	for _, id := range ids {
		if _, _, err := s.Register(ctx, id, k(1)); err != nil {
			t.Fatal(err)
		}
		b, err := s.PutBlob(ctx, store.BlobPut{Mailbox: id, Size: 4, TTL: 3 * time.Hour,
			Limits: store.Limits{TokenJTI: "b-" + id, TokenIssuedAt: c.Now(), TokenExpires: c.Now().Add(time.Hour)}}, bytes.NewReader([]byte("blob")))
		if err != nil {
			t.Fatal(err)
		}
		blobs[id] = b.ID
	}
	if _, err := s.Rotate(ctx, "MBXMARKERret", "MBXMARKERnew", k(2), c.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	sw.down.Store(true)
	clean := func(what string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s: no error with the blob store down", what)
		}
		msg := err.Error()
		if strings.Contains(msg, "MBXMARKER") || strings.Contains(msg, "blobs/") {
			t.Fatalf("%s: the error names what was asked for: %q", what, msg)
		}
		for _, id := range blobs {
			if strings.Contains(msg, id) {
				t.Fatalf("%s: the error names a blob: %q", what, msg)
			}
		}
		if !strings.Contains(msg, "s3 ") {
			t.Fatalf("%s: not the scrubbed S3 error: %q", what, msg)
		}
	}
	// The SDK's own text does carry the key: what the scrub is for.
	if _, err := dead.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String("b"), Key: aws.String("blobs/MBXMARKERraw/x")}); err == nil || !strings.Contains(err.Error(), "MBXMARKERraw") {
		t.Fatalf("the raw SDK error: %v", err)
	}
	_, err = s.DeleteMailbox(ctx, "MBXMARKERdel", k(1), c.Now().Add(90*time.Second), c.Now().Add(time.Hour))
	clean("delete", err)
	_, _, err = s.OpenBlob(ctx, "MBXMARKERget", blobs["MBXMARKERget"])
	clean("open blob", err)
	c.Add(time.Hour + 11*time.Minute)
	_, err = s.Sweep(ctx)
	clean("sweep", err)

	// DynamoDB: a transport failure names nothing either.
	deadDB := dynamodb.New(dynamodb.Options{Region: "us-east-1", BaseEndpoint: aws.String(deadEndpoint()),
		Credentials: aws.AnonymousCredentials{}, RetryMaxAttempts: 1})
	s2, err := dynamo.New(dynamo.Config{Table: "t", DB: deadDB, Now: c.Now})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = s2.Register(ctx, "MBXMARKERddb", k(1))
	if err == nil || strings.Contains(err.Error(), "MBXMARKER") || !strings.Contains(err.Error(), "dynamodb PutItem: transport") {
		t.Fatalf("a DynamoDB transport failure: %v", err)
	}
}

// A rotation whose transaction keeps conflicting gives up as busy (the
// API's 429), not as a plain error.
func TestRotateConflictsAreBusy(t *testing.T) {
	s, c, f := newFlaky(t)
	if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
		t.Fatal(err)
	}
	f.txConflicts = 1000
	_, err := s.Rotate(ctx, "a", "b", k(2), c.Now().Add(time.Hour))
	f.txConflicts = 0
	if !errors.Is(err, store.ErrBusy) {
		t.Fatalf("a rotation that kept conflicting: %v, want ErrBusy", err)
	}
}

// A rotation cancelled again and again for another reason (a bug, not
// contention) gives up as a plain error (500), not as busy.
func TestRotateOtherCancellationsAreNotBusy(t *testing.T) {
	s, c, f := newFlaky(t)
	if _, _, err := s.Register(ctx, "a", k(1)); err != nil {
		t.Fatal(err)
	}
	f.txConflicts, f.txCode = 1000, "ValidationError"
	_, err := s.Rotate(ctx, "a", "b", k(2), c.Now().Add(time.Hour))
	f.txConflicts = 0
	if err == nil || errors.Is(err, store.ErrBusy) {
		t.Fatalf("a rotation that kept failing validation: %v, want a plain error", err)
	}
}
