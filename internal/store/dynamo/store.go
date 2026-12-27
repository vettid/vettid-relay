// Package dynamo is a store.Backend on DynamoDB (state) and S3 (blob
// bodies), shared by any number of relay processes. It is the store for
// multi-task hosting: there is no single writer, and every operation that
// the SQLite store performs in one transaction is a DynamoDB transaction or
// a single conditional write here.
//
// # Table layout (one table, pk/sk strings, TTL attribute "ttl_s")
//
//	pk            sk               what
//	MB#<mailbox>  A                mailbox: pub, created, [delete_after, successor, preds, deleted, nb, gpk/gsk, tomb_keep, purging/purge_by (fence.go)]
//	MB#<mailbox>  S                counters: msgs, bytes, blob_bytes, deny; last_id; v; dead_at; nb; rec_*
//	MB#<mailbox>  M#<ulid>         message: sz, dep, exp, sender, jti, payload (binary)
//	MB#<mailbox>  L#<ulid>         lease of that message: lease_until, by (the collect that took it)
//	MB#<mailbox>  D#<kind>#<value> denylist entry: exp
//	MB#<mailbox>  T#<jti>          token quota usage: msgs, bytes, exp
//	MB#<mailbox>  X#<jti>          consumed one-shot open token: exp
//	MB#<mailbox>  B#<ulid>         blob metadata: sz, cr, exp, snd (the uploading key; absent before 0.9.2); body in S3 at blobs/<mailbox>/<ulid>
//	MB#<mailbox>  BS#<sender>      a sender's share of the mailbox's blobs (0.9.2): e_<ulid> = {s: size, e: exp} per blob, b (bytes), n (blobs), v; no TTL
//	MB#<mailbox>  C#<claim id>     claim marker (counts toward the storage cap)
//	CL#<claim id> CL               claim: mb, sz, exp, body
//	MB#<mailbox>  P#               the mailbox's live code claim (counts toward the storage cap; paircode.go)
//	PCB#…, PCI#…                   code claims and their ids (paircode.go)
//	META          PCN#<epoch>      an hour's pair-code lookup salt nonce (paircode.go)
//	META          LIFETIME         the high-water mark of the advertised token lifetimes: life_ms (§6.10)
//
// The sparse GSI "due" (gpk = "due", gsk = delete_after ms) lists rotated
// mailboxes so Sweep can purge them after their grace period. Attribute
// names avoid DynamoDB reserved words (size, data, ttl, until, stored, ...).
//
// # Deletion (protocol 0.5.0, §6.10)
//
// A deleted mailbox keeps two items as its tombstone: A with `deleted` (the
// mailbox never resolves again until its key re-registers), `nb` (tokens
// issued before it are refused after a re-registration) and gsk = the
// tombstone's expiry, so Sweep purges it like a rotated mailbox once every
// token minted before the deletion has expired; and S with dead_at = 0 and
// the same nb, so that a write on another process whose mailbox cache is
// stale still fails in its transaction. Everything else in the partition
// is deleted right away. A re-registration revives both items (keeping
// nb); Rotate keeps preds, the mailboxes rotated into this one, so a
// deletion can follow them (SQLite uses successor_id).
//
// # Consistency
//
// All reads that decide anything are strongly consistent. Expiry is always
// checked against the clock (items carry exp in ms); DynamoDB TTL only
// reclaims space, days later. Mailbox message/byte counts, blob+claim bytes
// and denylist size are counters on the S item, changed in the same
// transaction as the write they account for. Deletions that do not run in a
// transaction (ack, expiry, TTL) can leave a counter high; when a quota
// check fails the counter is recomputed from the items (at most once per
// ReconcileInterval per mailbox) and the write retried, so the observable
// behaviour matches the SQLite store's live counts. Token quotas are exact.
//
// Per-mailbox ULID order is commit order: each deposit's transaction
// requires its ULID to be greater than the mailbox's last_id and sets it, so
// a deposit that loses a race retries with a later ULID.
package dynamo

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"math/big"
	mrand "math/rand/v2"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/oklog/ulid/v2"

	"github.com/vettid/vettid-relay/internal/store"
)

// DB is the subset of the DynamoDB client the store uses.
type DB interface {
	GetItem(context.Context, *dynamodb.GetItemInput, ...func(*dynamodb.Options)) (*dynamodb.GetItemOutput, error)
	PutItem(context.Context, *dynamodb.PutItemInput, ...func(*dynamodb.Options)) (*dynamodb.PutItemOutput, error)
	UpdateItem(context.Context, *dynamodb.UpdateItemInput, ...func(*dynamodb.Options)) (*dynamodb.UpdateItemOutput, error)
	DeleteItem(context.Context, *dynamodb.DeleteItemInput, ...func(*dynamodb.Options)) (*dynamodb.DeleteItemOutput, error)
	Query(context.Context, *dynamodb.QueryInput, ...func(*dynamodb.Options)) (*dynamodb.QueryOutput, error)
	BatchGetItem(context.Context, *dynamodb.BatchGetItemInput, ...func(*dynamodb.Options)) (*dynamodb.BatchGetItemOutput, error)
	BatchWriteItem(context.Context, *dynamodb.BatchWriteItemInput, ...func(*dynamodb.Options)) (*dynamodb.BatchWriteItemOutput, error)
	TransactWriteItems(context.Context, *dynamodb.TransactWriteItemsInput, ...func(*dynamodb.Options)) (*dynamodb.TransactWriteItemsOutput, error)
}

// Objects is the subset of the S3 client the store uses for blob bodies.
type Objects interface {
	PutObject(context.Context, *s3.PutObjectInput, ...func(*s3.Options)) (*s3.PutObjectOutput, error)
	GetObject(context.Context, *s3.GetObjectInput, ...func(*s3.Options)) (*s3.GetObjectOutput, error)
	DeleteObject(context.Context, *s3.DeleteObjectInput, ...func(*s3.Options)) (*s3.DeleteObjectOutput, error)
}

// Config configures a Store.
type Config struct {
	Table  string
	Bucket string // blob bodies; may be empty if blobs are disabled
	DB     DB
	S3     Objects // nil if blobs are disabled

	Now func() time.Time // default time.Now

	// MailboxCacheTTL caches live, un-rotated mailboxes (id → pubkey) in
	// process; every deposit and every owner request (each long-poll) looks
	// its mailbox up. Pubkeys never change for an id, so the only staleness
	// is a rotation's deletion time, which is a whole rotation grace period
	// away: keep this well below the grace. Default 5 min; negative
	// disables.
	MailboxCacheTTL time.Duration
	// PurgeDelay is how long after a rotated mailbox's deletion time Sweep
	// purges it, so no request that passed the liveness check just before
	// the deadline is still writing. Default 10 min.
	PurgeDelay time.Duration
	// ReconcileInterval bounds counter recomputation per mailbox and kind.
	// Default 1 min.
	ReconcileInterval time.Duration
	// Tombstones is the tombstone policy for rotated-away mailboxes
	// removed at the end of their grace (default
	// store.DefaultTombstonePolicy).
	Tombstones store.TombstonePolicy
}

// Store implements store.Backend.
type Store struct {
	cfg Config
	now func() time.Time

	idMu    sync.Mutex
	entropy io.Reader

	cacheMu sync.Mutex
	cache   map[string]cachedMailbox

	beforeRevive func()        // tests only: runs between Register's read and its revive
	beforeRotate func()        // tests only: runs between Rotate's reads and its write
	beforePurge  func()        // tests only: runs between the sweep's read of a tombstone and its purge
	beforeMark   func()        // tests only: runs between DeleteMailbox's read and markDeleted
	duringPurge  func()        // tests only: runs once a purge holds the fence, before it lists what to delete
	afterPurge   func()        // tests only: runs once a purge deleted everything, before its holder commits
	afterMark    func()        // tests only: runs between a deletion's mark and its purge
	purgeBudget  time.Duration // tests only: overrides PurgeBudget

	// beforeCodeCleanup runs between a code claim's delete and the
	// cleanup of its id and marker (tests only).
	beforeCodeCleanup func()
	// beforeCodeDrop runs before a code claim's delete by dropCode
	// (tests only).
	beforeCodeDrop func()
}

type cachedMailbox struct {
	mb store.Mailbox
	at time.Time
}

var _ store.Backend = (*Store)(nil)

// New returns a Store. The table must exist (CreateTable for tests; CDK in
// production).
func New(cfg Config) (*Store, error) {
	if cfg.Table == "" || cfg.DB == nil {
		return nil, errors.New("dynamo: table and client are required")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.MailboxCacheTTL == 0 {
		cfg.MailboxCacheTTL = 5 * time.Minute
	}
	if cfg.PurgeDelay == 0 {
		cfg.PurgeDelay = 10 * time.Minute
	}
	if cfg.ReconcileInterval == 0 {
		cfg.ReconcileInterval = time.Minute
	}
	// The clients' errors are scrubbed of what they asked for (scrub.go).
	cfg.DB = scrubDB{db: cfg.DB}
	if cfg.S3 != nil {
		cfg.S3 = scrubObjects{o: cfg.S3}
	}
	return &Store{cfg: cfg, now: cfg.Now, entropy: ulid.Monotonic(rand.Reader, 0), cache: map[string]cachedMailbox{}}, nil
}

// Close implements store.Backend (the SDK clients hold no resources).
func (s *Store) Close() error { return nil }

// SetTombstones implements store.LifetimeMarker.
func (s *Store) SetTombstones(p store.TombstonePolicy) { s.cfg.Tombstones = p }

// tombstones is the tombstone policy raised to the mark stored now
// (another process may have raised it since this one started), for the
// removals this store makes itself: a rotated mailbox past its grace.
func (s *Store) tombstones(ctx context.Context) (store.TombstonePolicy, error) {
	mark, err := s.LifetimeMark(ctx)
	if err != nil {
		return store.TombstonePolicy{}, err
	}
	return s.cfg.Tombstones.WithMark(mark), nil
}

// LifetimeMark implements store.LifetimeMarker: one consistent read. A
// missing item (the relay raises it at every start) is an error.
func (s *Store) LifetimeMark(ctx context.Context) (time.Duration, error) {
	out, err := s.cfg.DB.GetItem(ctx, &dynamodb.GetItemInput{
		TableName: &s.cfg.Table, Key: key("META", "LIFETIME"), ConsistentRead: aws.Bool(true),
	})
	if err != nil {
		return 0, err
	}
	if _, ok := out.Item["life_ms"]; !ok {
		return 0, errors.New("dynamo: no lifetime mark stored")
	}
	return markFrom(out.Item)
}

// markFrom reads life_ms: a number that is a whole int64 is checked by
// store.MarkFromMillis; anything else stored there (by hand) can't be read.
func markFrom(it item) (time.Duration, error) {
	if v, ok := getN(it, "life_ms"); ok {
		return store.MarkFromMillis(v)
	}
	switch v := it["life_ms"].(type) {
	case *types.AttributeValueMemberN:
		return 0, store.MarkUnreadable(v.Value)
	case *types.AttributeValueMemberS:
		return 0, store.MarkUnreadable(fmt.Sprintf("%q, a string; it must be a Number", v.Value))
	default:
		return 0, store.MarkUnreadable("not a Number; it must be a Number")
	}
}

// withVals returns it with o's entries added.
func withVals(it, o item) item {
	for k, v := range o {
		it[k] = v
	}
	return it
}

// heldKeep is the tombstone expiry an account item holds (ms): its gsk (a
// deletion's or a retire's expiry; a rotated mailbox's delete_after) and
// tomb_keep (an earlier tombstone's, kept when the key registered again).
// Wherever gsk is removed or replaced, the larger is carried forward, so
// no tombstone is shortened (§6.10).
func heldKeep(it item) int64 { return max(getN0(it, "gsk"), getN0(it, "tomb_keep")) }

// getAccount is the account item, read consistently (nil: none).
func (s *Store) getAccount(ctx context.Context, id string) (item, error) {
	out, err := s.cfg.DB.GetItem(ctx, &dynamodb.GetItemInput{
		TableName: &s.cfg.Table, Key: key(mbPK(id), skAccount), ConsistentRead: aws.Bool(true),
	})
	if err != nil {
		return nil, err
	}
	return out.Item, nil
}

// RaiseLifetimeMark implements store.LifetimeMarker: a conditional write
// that only raises life_ms, then a consistent read of what is stored.
func (s *Store) RaiseLifetimeMark(ctx context.Context, d time.Duration) (time.Duration, error) {
	if err := store.CheckRaise(d); err != nil {
		return 0, err
	}
	if d <= 0 {
		d = time.Millisecond // nothing to raise: the read below reports the mark
	}
	_, err := s.cfg.DB.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:                 &s.cfg.Table,
		Key:                       key("META", "LIFETIME"),
		UpdateExpression:          aws.String("SET life_ms = :v"),
		ConditionExpression:       aws.String("attribute_not_exists(life_ms) OR life_ms < :v"),
		ExpressionAttributeValues: item{":v": avN(d.Milliseconds())},
	})
	if err != nil && !isCCF(err) {
		return 0, err
	}
	out, err := s.cfg.DB.GetItem(ctx, &dynamodb.GetItemInput{
		TableName: &s.cfg.Table, Key: key("META", "LIFETIME"), ConsistentRead: aws.Bool(true),
	})
	if err != nil {
		return 0, err
	}
	if _, ok := out.Item["life_ms"]; !ok {
		return 0, errors.New("dynamo: lifetime mark missing after its write")
	}
	return markFrom(out.Item)
}

// Ping implements store.Backend: one cheap read.
func (s *Store) Ping(ctx context.Context) error {
	_, err := s.cfg.DB.GetItem(ctx, &dynamodb.GetItemInput{
		TableName: &s.cfg.Table,
		Key:       key("PING", "PING"),
	})
	return err
}

// ------------------------------------------------------------- attributes

const (
	skAccount = "A"
	skStats   = "S"
	dueGSI    = "due"
	dueValue  = "due"
)

func mbPK(id string) string             { return "MB#" + id }
func msgSK(id string) string            { return "M#" + id }
func leaseSK(id string) string          { return "L#" + id }
func denySK(kind, v string) string      { return "D#" + kind + "#" + v }
func tokenSK(jti string) string         { return "T#" + jti }
func consumedSK(jti string) string      { return "X#" + jti }
func blobSK(id string) string           { return "B#" + id }
func claimMarkSK(id string) string      { return "C#" + id }
func claimPK(id string) string          { return "CL#" + id }
func blobKey(mb, id string) string      { return "blobs/" + mb + "/" + id }
func ms(t time.Time) int64              { return t.UnixMilli() }
func fromMS(v int64) time.Time          { return time.UnixMilli(v).UTC() }
func ttlSec(t time.Time) int64          { return t.Unix() + 1 }
func avS(v string) types.AttributeValue { return &types.AttributeValueMemberS{Value: v} }
func avN(v int64) types.AttributeValue {
	return &types.AttributeValueMemberN{Value: strconv.FormatInt(v, 10)}
}
func avB(v []byte) types.AttributeValue {
	if v == nil {
		v = []byte{}
	}
	return &types.AttributeValueMemberB{Value: v}
}

type item = map[string]types.AttributeValue

func key(pk, sk string) item { return item{"pk": avS(pk), "sk": avS(sk)} }

func getS(it item, k string) string {
	if v, ok := it[k].(*types.AttributeValueMemberS); ok {
		return v.Value
	}
	return ""
}

func getN(it item, k string) (int64, bool) {
	if v, ok := it[k].(*types.AttributeValueMemberN); ok {
		n, err := strconv.ParseInt(v.Value, 10, 64)
		return n, err == nil
	}
	return 0, false
}

func getN0(it item, k string) int64 { n, _ := getN(it, k); return n }

func getB(it item, k string) []byte {
	if v, ok := it[k].(*types.AttributeValueMemberB); ok {
		return v.Value
	}
	return nil
}

func isCCF(err error) bool {
	var e *types.ConditionalCheckFailedException
	return errors.As(err, &e)
}

// isTxConflict is a single-item write refused because a transaction on
// the item was in flight (a purge's batch checks the account item); the
// SDK doesn't retry it. Nothing was written: try again.
func isTxConflict(err error) bool {
	var e *types.TransactionConflictException
	return errors.As(err, &e)
}

// txReasons returns the per-item cancellation codes of a cancelled
// transaction (nil if err is something else).
func txReasons(err error) []types.CancellationReason {
	var e *types.TransactionCanceledException
	if errors.As(err, &e) {
		return e.CancellationReasons
	}
	return nil
}

func reasonCode(r []types.CancellationReason, i int) string {
	if i < 0 || i >= len(r) || r[i].Code == nil {
		return ""
	}
	return *r[i].Code
}

func isConflict(r []types.CancellationReason) bool {
	for i := range r {
		if c := reasonCode(r, i); c == "TransactionConflict" || c == "ThrottlingError" || c == "ProvisionedThroughputExceeded" {
			return true
		}
	}
	return false
}

// backoff sleeps before retry attempt n (jittered, growing, capped).
func backoff(ctx context.Context, n int) error {
	d := time.Duration(5+mrand.IntN(10*(n+1))) * time.Millisecond
	t := time.NewTimer(min(d, 250*time.Millisecond))
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

const maxTxAttempts = 30

// newID returns a fresh ULID strictly greater than after (if given).
func (s *Store) newID(t time.Time, after string) string {
	s.idMu.Lock()
	id := ulid.MustNew(ulid.Timestamp(t), s.entropy)
	s.idMu.Unlock()
	if after != "" && id.String() <= after {
		if prev, err := ulid.ParseStrict(after); err == nil {
			return increment(prev).String()
		}
	}
	return id.String()
}

// increment returns the ULID one greater than u (128-bit big-endian add).
func increment(u ulid.ULID) ulid.ULID {
	n := new(big.Int).SetBytes(u[:])
	n.Add(n, big.NewInt(1))
	var out ulid.ULID
	b := n.Bytes()
	if len(b) > len(out) {
		return u // overflow: cannot happen before year 10889
	}
	copy(out[len(out)-len(b):], b)
	return out
}

// --------------------------------------------------------------- mailboxes

func parseMailbox(it item) store.Mailbox {
	mb := store.Mailbox{ID: strings.TrimPrefix(getS(it, "pk"), "MB#"), PubKey: getB(it, "pub"), CreatedAt: fromMS(getN0(it, "created"))}
	if d, ok := getN(it, "delete_after"); ok {
		t := fromMS(d)
		mb.DeleteAfter = &t
	}
	if _, ok := it["deleted"]; ok {
		// A tombstone is dead on every clock (the zero time is long past).
		mb.DeleteAfter = &time.Time{}
	}
	if nb, ok := getN(it, "nb"); ok {
		mb.TokensNotBefore = fromMS(nb)
	}
	return mb
}

// dead reports a mailbox past its rotation grace or deleted.
func dead(mb store.Mailbox, now time.Time) bool {
	return mb.DeleteAfter != nil && !now.Before(*mb.DeleteAfter)
}

func (s *Store) getMailbox(ctx context.Context, id string) (store.Mailbox, bool, error) {
	out, err := s.cfg.DB.GetItem(ctx, &dynamodb.GetItemInput{
		TableName: &s.cfg.Table, Key: key(mbPK(id), skAccount), ConsistentRead: aws.Bool(true),
	})
	if err != nil {
		return store.Mailbox{}, false, err
	}
	if len(out.Item) == 0 {
		return store.Mailbox{}, false, nil
	}
	return parseMailbox(out.Item), true, nil
}

// Forget drops mailboxes from this process's cache (another process
// deleted them: api.Server.MailboxGone).
func (s *Store) Forget(ids ...string) { s.forget(ids...) }

func (s *Store) forget(ids ...string) {
	s.cacheMu.Lock()
	for _, id := range ids {
		delete(s.cache, id)
	}
	s.cacheMu.Unlock()
}

// Register implements store.Backend. tokensNotBefore comes from the
// consistent read or the write that decided the answer, never the cache:
// none for a mailbox item created new (a tombstone keeps its item, so a
// new item means none is held).
func (s *Store) Register(ctx context.Context, id string, pub []byte) (bool, time.Time, error) {
	for attempt := 0; attempt < maxTxAttempts; attempt++ {
		_, err := s.cfg.DB.PutItem(ctx, &dynamodb.PutItemInput{
			TableName: &s.cfg.Table,
			Item: item{
				"pk": avS(mbPK(id)), "sk": avS(skAccount),
				"pub": avB(pub), "created": avN(ms(s.now())),
			},
			ConditionExpression: aws.String("attribute_not_exists(pk)"),
		})
		if err == nil {
			s.forget(id)
			return true, time.Time{}, nil
		}
		if isTxConflict(err) { // a purge's batch in flight on the item
			if err := backoff(ctx, attempt); err != nil {
				return false, time.Time{}, err
			}
			continue
		}
		if !isCCF(err) {
			return false, time.Time{}, err
		}
		it, err := s.getAccount(ctx, id)
		if err != nil {
			return false, time.Time{}, err
		}
		if len(it) == 0 {
			continue // purged in between; try again
		}
		mb := parseMailbox(it)
		if subtle.ConstantTimeCompare(mb.PubKey, pub) != 1 {
			return false, time.Time{}, fmt.Errorf("store: mailbox id collision")
		}
		if !dead(mb, s.now()) {
			return false, mb.TokensNotBefore, nil
		}
		// Deleted, or past its rotation grace and not purged yet: the key
		// starts a fresh, empty mailbox. A rotated-away one is removed now:
		// its tokens get the tombstone it would have got from the sweep.
		// The mark is read for the removal's expiry, which tomb_keep keeps
		// even when setNB loses to the stored nb.
		var setNB time.Time
		keep := heldKeep(it)
		if !mb.DeleteAfter.IsZero() { // not a deletion tombstone (parseMailbox)
			p, err := s.tombstones(ctx)
			if err != nil {
				return false, time.Time{}, err
			}
			var removed time.Time
			setNB, removed = p.Times(s.now())
			keep = max(keep, ms(removed))
		}
		if s.beforeRevive != nil {
			s.beforeRevive()
		}
		nb, revived, err := s.revive(ctx, id, pub, mb.TokensNotBefore, setNB, keep)
		if err != nil {
			return false, time.Time{}, err
		}
		if revived {
			return true, nb, nil
		}
		// Changed since the read, or another purge holds the fence: wait
		// for it rather than revive what it is deleting.
		if err := backoff(ctx, attempt); err != nil {
			return false, time.Time{}, err
		}
	}
	return false, time.Time{}, fmt.Errorf("dynamo: register: the mailbox kept changing (purged, deleted or retired meanwhile): %w", store.ErrBusy)
}

// revive turns a dead mailbox item back into a fresh, empty, live mailbox:
// its contents are purged first, then A and S are reset in one
// transaction that requires the mailbox to be still dead, with the nb it
// was read with (seenNB; false: it changed meanwhile, look again). nb
// stays: tokens minted before a deletion remain refused. A non-zero setNB
// (a rotated-away mailbox removed now) raises it, never lowers it. It
// returns the nb the mailbox is left with, which registration reports.
func (s *Store) revive(ctx context.Context, id string, pub []byte, seenNB, setNB time.Time, keep int64) (time.Time, bool, error) {
	defer s.forget(id)
	now := s.now()
	// The fence first: no other purge deletes while this one revives, and
	// this one commits only while it holds the fence.
	tok, ok, err := s.fence(ctx, id, deadCond, item{":p": avB(pub), ":now": avN(ms(now))})
	if err != nil || !ok {
		return time.Time{}, false, err
	}
	if _, err := s.purgeFenced(ctx, id, tok); err != nil {
		s.unfence(ctx, id, tok)
		if errors.Is(err, errFenceLost) {
			return time.Time{}, false, nil // taken over: read again
		}
		return time.Time{}, false, err
	}
	setA, setS := "SET created = :now", "SET msgs = :z, bytes = :z, blob_bytes = :z, deny = :z, v = if_not_exists(v, :z) + :one"
	valsA, valsS := item{":p": avB(pub), ":now": avN(ms(now)), ":tk": avN(keep), ":fby": avS(tok)}, item{":z": avN(0), ":one": avN(1)}
	nb := seenNB
	if setNB.After(nb) {
		nb = setNB
		setA = setA + ", nb = :nb"
		valsA[":nb"] = avN(ms(nb))
	}
	// The counters item carries nb too (deposits check it there): written
	// whenever there is one, so a counters item the sweep removed in a race
	// can't leave the revived mailbox without it.
	if !nb.IsZero() {
		setS = setS + ", nb = :nb"
		valsS[":nb"] = avN(ms(nb))
	}
	// The nb read: a deletion or a retire since (which may raise it) sends
	// the registration back to read again, so what it reports is what
	// deposits are checked against.
	// tomb_keep only grows: a gsk or tomb_keep raised since the read fails
	// this, and the registration reads again.
	cond := "purge_by = :fby AND pub = :p AND (attribute_exists(deleted) OR delete_after <= :now) AND " +
		"(attribute_not_exists(gsk) OR gsk <= :tk) AND (attribute_not_exists(tomb_keep) OR tomb_keep <= :tk) AND "
	if seenNB.IsZero() {
		cond += "attribute_not_exists(nb)"
	} else {
		cond += "nb = :seen"
		valsA[":seen"] = avN(ms(seenNB))
	}
	_, err = s.cfg.DB.TransactWriteItems(ctx, &dynamodb.TransactWriteItemsInput{TransactItems: []types.TransactWriteItem{
		{Update: &types.Update{
			TableName: &s.cfg.Table,
			Key:       key(mbPK(id), skAccount),
			// tomb_keep keeps the tombstone's expiry (heldKeep, and this
			// removal's), as gsk leaves the sweep index here, so a later
			// deletion never shortens it (§6.10).
			UpdateExpression:          aws.String(setA + ", tomb_keep = :tk REMOVE deleted, delete_after, successor, preds, gpk, gsk, purging, purge_by"),
			ConditionExpression:       aws.String(cond),
			ExpressionAttributeValues: valsA,
		}},
		{Update: &types.Update{
			TableName:                 &s.cfg.Table,
			Key:                       key(mbPK(id), skStats),
			UpdateExpression:          aws.String(setS + " REMOVE dead_at"),
			ExpressionAttributeValues: valsS,
		}},
	}})
	if err == nil {
		return nb.Truncate(time.Millisecond), true, nil
	}
	s.unfence(ctx, id, tok)
	if r := txReasons(err); r != nil && (reasonCode(r, 0) == "ConditionalCheckFailed" || isConflict(r)) {
		return time.Time{}, false, nil
	}
	return time.Time{}, false, err
}

// Mailbox implements store.Backend.
func (s *Store) Mailbox(ctx context.Context, id string) (store.Mailbox, error) {
	now := s.now()
	if s.cfg.MailboxCacheTTL > 0 {
		s.cacheMu.Lock()
		c, ok := s.cache[id]
		s.cacheMu.Unlock()
		if ok && now.Sub(c.at) < s.cfg.MailboxCacheTTL && now.Sub(c.at) >= 0 {
			return c.mb, nil
		}
	}
	mb, ok, err := s.getMailbox(ctx, id)
	if err != nil {
		return store.Mailbox{}, err
	}
	if !ok || dead(mb, now) {
		return store.Mailbox{}, store.ErrNotFound
	}
	if s.cfg.MailboxCacheTTL > 0 && mb.DeleteAfter == nil {
		s.cacheMu.Lock()
		if len(s.cache) > 100_000 {
			clear(s.cache)
		}
		s.cache[id] = cachedMailbox{mb: mb, at: now}
		s.cacheMu.Unlock()
	}
	return mb, nil
}

// Rotate implements store.Backend in one transaction: schedule the old
// mailbox (never later than an existing schedule), create or revive the
// successor, and mark the old mailbox's counters item dead at the same time
// so a deposit racing the deadline fails. It returns the successor's nb as
// the transaction wrote it (the condition on nb makes the item's nb exactly
// succNB when it commits): zero when the successor has none.
func (s *Store) Rotate(ctx context.Context, oldID, newID string, newPub []byte, deleteAfter time.Time) (time.Time, error) {
	defer s.forget(oldID, newID)
	for attempt := 0; ; attempt++ {
		now := s.now()
		old, ok, err := s.getMailbox(ctx, oldID)
		if err != nil {
			return time.Time{}, err
		}
		if !ok || dead(old, now) {
			return time.Time{}, store.ErrNotFound
		}
		// A successor id that was deleted before starts empty (its
		// contents are normally purged already).
		succ, err := s.getAccount(ctx, newID)
		if err != nil {
			return time.Time{}, err
		}
		succDead := len(succ) > 0 && dead(parseMailbox(succ), now)
		// The successor's gsk is removed below: its tombstone's expiry
		// stays as tomb_keep, which only grows (§6.10).
		succKeep := heldKeep(succ)
		// A successor past its rotation grace (not deleted, not swept yet)
		// is removed now, as Register's revive does: its tokens issued
		// before the removal are refused (nb), and its tombstone kept.
		succNB := getN0(succ, "nb")
		if len(succ) > 0 {
			if sm := parseMailbox(succ); sm.DeleteAfter != nil && !now.Before(*sm.DeleteAfter) {
				if _, deleted := succ["deleted"]; !deleted {
					p, err := s.tombstones(ctx)
					if err != nil {
						return time.Time{}, err
					}
					rnb, rkeep := p.Times(now)
					succNB, succKeep = max(succNB, ms(rnb)), max(succKeep, ms(rkeep))
				}
			}
		}
		succSetA, succSetS := "", "REMOVE dead_at"
		succValsS := item{}
		if succNB > 0 {
			succSetA = ", nb = :snb"
			succSetS = "SET nb = :snb REMOVE dead_at"
			succValsS[":snb"] = avN(succNB)
		}
		// nb only grows: one raised since the read (a deletion) fails the
		// write, and Rotate reads again. With no nb read, a deletion since
		// the read also raises gsk past :tk, so the gsk condition would
		// fail the write too; attribute_not_exists(nb) states the rule
		// directly, so the nb returned is the nb committed.
		succNBCond := " AND attribute_not_exists(nb)"
		succValsA := item{}
		if succNB > 0 {
			succNBCond = " AND (attribute_not_exists(nb) OR nb <= :snb)"
			succValsA[":snb"] = avN(succNB)
		}
		if s.beforeRotate != nil {
			s.beforeRotate()
		}
		// A live or new successor must not be under a purge by the write;
		// a dead one is emptied under the fence (taken now, after the
		// reads), and the write requires it still held.
		succFence, succValsF, tok := " AND attribute_not_exists(purge_by)", item{}, ""
		if succDead {
			if subtle.ConstantTimeCompare(getB(succ, "pub"), newPub) != 1 {
				return time.Time{}, fmt.Errorf("store: mailbox id collision")
			}
			var fok bool
			tok, fok, err = s.fence(ctx, newID, deadCond, item{":p": avB(newPub), ":now": avN(ms(now))})
			if err != nil {
				return time.Time{}, err
			}
			if !fok { // changed since the read, or another purge holds it
				if attempt >= maxTxAttempts {
					return time.Time{}, fmt.Errorf("dynamo: rotate: %w", errPurging)
				}
				if err := backoff(ctx, attempt); err != nil {
					return time.Time{}, err
				}
				continue
			}
			if _, err := s.purgeFenced(ctx, newID, tok); err != nil {
				s.unfence(ctx, newID, tok)
				if !errors.Is(err, errFenceLost) {
					return time.Time{}, err
				}
				// Taken over: read again.
				if attempt >= maxTxAttempts {
					return time.Time{}, fmt.Errorf("dynamo: rotate: %w", errPurging)
				}
				if err := backoff(ctx, attempt); err != nil {
					return time.Time{}, err
				}
				continue
			}
			succFence, succValsF = " AND purge_by = :fby", item{":fby": avS(tok)}
		}
		// A dead successor becomes a fresh mailbox, as a revive leaves it:
		// new counters and version, no links of the mailbox it was.
		succExprA := "SET pub = if_not_exists(pub, :p), created = if_not_exists(created, :now), tomb_keep = :tk" + succSetA +
			" ADD preds :old REMOVE delete_after, deleted, gpk, gsk"
		if succDead {
			succExprA = "SET created = :now, tomb_keep = :tk, preds = :old" + succSetA +
				" REMOVE delete_after, deleted, successor, gpk, gsk, purging, purge_by"
			succSetS = "SET msgs = :z, bytes = :z, blob_bytes = :z, deny = :z, v = if_not_exists(v, :z) + :one"
			if succNB > 0 {
				succSetS += ", nb = :snb"
			}
			succSetS += " REMOVE dead_at"
			succValsS[":z"], succValsS[":one"] = avN(0), avN(1)
		}
		da := deleteAfter
		oldCond := "pub = :oldpub AND attribute_not_exists(delete_after) AND attribute_not_exists(deleted)"
		vals := item{":oldpub": avB(old.PubKey), ":da": avN(ms(da)), ":new": avS(newID), ":due": avS(dueValue)}
		if old.DeleteAfter != nil {
			if old.DeleteAfter.Before(da) {
				da = *old.DeleteAfter
				vals[":da"] = avN(ms(da))
			}
			oldCond = "pub = :oldpub AND delete_after = :prev AND attribute_not_exists(deleted)"
			vals[":prev"] = avN(ms(*old.DeleteAfter))
		}
		_, err = s.cfg.DB.TransactWriteItems(ctx, &dynamodb.TransactWriteItemsInput{TransactItems: []types.TransactWriteItem{
			{Update: &types.Update{
				TableName:                 &s.cfg.Table,
				Key:                       key(mbPK(oldID), skAccount),
				UpdateExpression:          aws.String("SET delete_after = :da, successor = :new, gpk = :due, gsk = :da"),
				ConditionExpression:       &oldCond,
				ExpressionAttributeValues: vals,
			}},
			{Update: &types.Update{
				TableName:        &s.cfg.Table,
				Key:              key(mbPK(newID), skAccount),
				UpdateExpression: aws.String(succExprA),
				ConditionExpression: aws.String("(attribute_not_exists(pk) OR pub = :p) AND " +
					"(attribute_not_exists(gsk) OR gsk <= :tk) AND (attribute_not_exists(tomb_keep) OR tomb_keep <= :tk)" + succNBCond + succFence),
				ExpressionAttributeValues: withVals(withVals(item{
					":p": avB(newPub), ":now": avN(ms(now)), ":old": &types.AttributeValueMemberSS{Value: []string{oldID}},
					":tk": avN(succKeep),
				}, succValsA), succValsF),
			}},
			{Update: &types.Update{
				TableName:                 &s.cfg.Table,
				Key:                       key(mbPK(oldID), skStats),
				UpdateExpression:          aws.String("SET dead_at = :da"),
				ExpressionAttributeValues: item{":da": avN(ms(da))},
			}},
			{Update: &types.Update{
				TableName:                 &s.cfg.Table,
				Key:                       key(mbPK(newID), skStats),
				UpdateExpression:          aws.String(succSetS),
				ExpressionAttributeValues: nilIfEmpty(succValsS),
			}},
		}})
		if err == nil {
			return committedNB(succNB), nil
		}
		if tok != "" {
			s.unfence(ctx, newID, tok)
		}
		r := txReasons(err)
		if r == nil {
			return time.Time{}, err
		}
		if reasonCode(r, 1) == "ConditionalCheckFailed" {
			// Another key's mailbox, or its tombstone raised since the read
			// (then read again).
			cur, gerr := s.getAccount(ctx, newID)
			if gerr != nil {
				return time.Time{}, gerr
			}
			if len(cur) > 0 && subtle.ConstantTimeCompare(getB(cur, "pub"), newPub) != 1 {
				return time.Time{}, fmt.Errorf("store: mailbox id collision")
			}
			if attempt >= maxTxAttempts {
				return time.Time{}, fmt.Errorf("dynamo: rotate: the successor kept changing: %w (%w)", store.ErrBusy, err)
			}
			if err := backoff(ctx, attempt); err != nil {
				return time.Time{}, err
			}
			continue
		}
		if attempt >= maxTxAttempts {
			if isConflict(r) { // conflicts or throttling: busy (429)
				return time.Time{}, fmt.Errorf("dynamo: rotate: kept conflicting: %w (%w)", store.ErrBusy, err)
			}
			return time.Time{}, fmt.Errorf("dynamo: rotate: %w", err)
		}
		if err := backoff(ctx, attempt); err != nil {
			return time.Time{}, err
		}
	}
}

// committedNB is the tokens-not-before a write of nb (ms; 0: none) left.
func committedNB(nb int64) time.Time {
	if nb <= 0 {
		return time.Time{}
	}
	return fromMS(nb)
}

// --------------------------------------------------------------- counters

// counter kinds and the timestamp attribute gating their recomputation.
const (
	kindMsgs   = "rec_m"
	kindStored = "rec_s"
	kindDeny   = "rec_d"
)

// reconcile recomputes a mailbox counter from its items, deleting expired
// items on the way (space only — they no longer count). It runs at most
// once per ReconcileInterval per mailbox and kind, and only commits if no
// counted write happened meanwhile (v unchanged). It reports whether it
// recomputed.
func (s *Store) reconcile(ctx context.Context, mailbox, kind string) (bool, error) {
	now := s.now()
	out, err := s.cfg.DB.GetItem(ctx, &dynamodb.GetItemInput{
		TableName: &s.cfg.Table, Key: key(mbPK(mailbox), skStats), ConsistentRead: aws.Bool(true),
	})
	if err != nil {
		return false, err
	}
	if last, ok := getN(out.Item, kind); ok && now.Sub(fromMS(last)) < s.cfg.ReconcileInterval && now.Sub(fromMS(last)) >= 0 {
		return false, nil
	}
	v, hasV := getN(out.Item, "v")

	var prefixes []string
	switch kind {
	case kindMsgs:
		prefixes = []string{"M#"}
	case kindStored:
		prefixes = []string{"B#", "C#", skCodePtr}
	case kindDeny:
		prefixes = []string{"D#"}
	}
	var count, sum int64
	for _, p := range prefixes {
		err := s.queryAll(ctx, &dynamodb.QueryInput{
			KeyConditionExpression:    aws.String("pk = :pk AND begins_with(sk, :p)"),
			ExpressionAttributeValues: item{":pk": avS(mbPK(mailbox)), ":p": avS(p)},
			ProjectionExpression:      aws.String("pk, sk, exp, sz"),
		}, func(it item) error {
			exp, _ := getN(it, "exp")
			if exp > ms(now) {
				count++
				sum += getN0(it, "sz")
				return nil
			}
			return s.dropExpired(ctx, mailbox, getS(it, "sk"), now)
		})
		if err != nil {
			return false, err
		}
	}
	var set string
	vals := item{":now": avN(ms(now)), ":one": avN(1)}
	switch kind {
	case kindMsgs:
		set = "msgs = :c, bytes = :b"
		vals[":c"], vals[":b"] = avN(count), avN(sum)
	case kindStored:
		set = "blob_bytes = :b"
		vals[":b"] = avN(sum)
	case kindDeny:
		set = "deny = :c"
		vals[":c"] = avN(count)
	}
	cond := "attribute_not_exists(v)"
	if hasV {
		cond = "v = :v0"
		vals[":v0"] = avN(v)
	}
	_, err = s.cfg.DB.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:                 &s.cfg.Table,
		Key:                       key(mbPK(mailbox), skStats),
		UpdateExpression:          aws.String("SET " + set + ", " + kind + " = :now, v = if_not_exists(v, :zero) + :one"),
		ConditionExpression:       &cond,
		ExpressionAttributeValues: withZero(vals),
	})
	if isCCF(err) {
		return false, nil // a concurrent write moved the counters; leave them
	}
	return err == nil, err
}

func withZero(v item) item { v[":zero"] = avN(0); return v }

// dropExpired deletes one expired item found while scanning a mailbox
// (no counter change: callers recount or never counted it).
func (s *Store) dropExpired(ctx context.Context, mailbox, sk string, now time.Time) error {
	out, err := s.cfg.DB.DeleteItem(ctx, &dynamodb.DeleteItemInput{
		TableName:                 &s.cfg.Table,
		Key:                       key(mbPK(mailbox), sk),
		ConditionExpression:       aws.String("exp <= :now"),
		ExpressionAttributeValues: item{":now": avN(ms(now))},
		ReturnValues:              types.ReturnValueAllOld,
	})
	if err != nil && !isCCF(err) {
		return err
	}
	switch {
	case strings.HasPrefix(sk, "M#"):
		return s.deleteKey(ctx, mbPK(mailbox), leaseSK(strings.TrimPrefix(sk, "M#")))
	case strings.HasPrefix(sk, "B#"):
		id := strings.TrimPrefix(sk, "B#")
		if out != nil && len(out.Attributes) > 0 {
			// It leaves its sender's share with it (the counters are
			// recounted by the caller).
			if err := s.leaveShare(ctx, mailbox, getS(out.Attributes, "snd"), id, getN0(out.Attributes, "sz")); err != nil {
				return err
			}
		}
		if s.cfg.S3 != nil {
			_, err := s.cfg.S3.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &s.cfg.Bucket, Key: aws.String(blobKey(mailbox, id))})
			return err
		}
	}
	return nil
}

func (s *Store) deleteKey(ctx context.Context, pk, sk string) error {
	_, err := s.cfg.DB.DeleteItem(ctx, &dynamodb.DeleteItemInput{TableName: &s.cfg.Table, Key: key(pk, sk)})
	return err
}

// adjust applies counter deltas outside a transaction (after a delete).
// A missing counters item is left alone.
func (s *Store) adjust(ctx context.Context, mailbox string, deltas map[string]int64) error {
	var parts []string
	vals := item{":one": avN(1)}
	i := 0
	for k, d := range deltas {
		ph := fmt.Sprintf(":d%d", i)
		parts = append(parts, k+" "+ph)
		vals[ph] = avN(d)
		i++
	}
	_, err := s.cfg.DB.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:                 &s.cfg.Table,
		Key:                       key(mbPK(mailbox), skStats),
		UpdateExpression:          aws.String("ADD " + strings.Join(parts, ", ") + ", v :one"),
		ConditionExpression:       aws.String("attribute_exists(sk)"),
		ExpressionAttributeValues: vals,
	})
	if isCCF(err) {
		return nil
	}
	return err
}

// queryAll runs a strongly consistent query over all pages.
func (s *Store) queryAll(ctx context.Context, in *dynamodb.QueryInput, fn func(item) error) error {
	in.TableName = &s.cfg.Table
	if in.IndexName == nil {
		in.ConsistentRead = aws.Bool(true)
	}
	for {
		out, err := s.cfg.DB.Query(ctx, in)
		if err != nil {
			return err
		}
		for _, it := range out.Items {
			if err := fn(it); err != nil {
				return err
			}
		}
		if len(out.LastEvaluatedKey) == 0 {
			return nil
		}
		in.ExclusiveStartKey = out.LastEvaluatedKey
	}
}
