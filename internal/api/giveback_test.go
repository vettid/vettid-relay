package api

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"

	"github.com/vettid/vettid-relay/internal/coord"
	"github.com/vettid/vettid-relay/internal/metrics"
	"github.com/vettid/vettid-relay/internal/store"
	"github.com/vettid/vettid-relay/internal/store/dynamo"
	"github.com/vettid/vettid-relay/internal/testutil/ddblocal"
	"github.com/vettid/vettid-relay/internal/testutil/fakes3"
	"github.com/vettid/vettid-relay/internal/testutil/vklocal"
)

// gateDB: the first write of lease sk is applied, its answer lost; the
// repeats wait for gate and fail.
type gateDB struct {
	dynamo.DB
	mu   sync.Mutex
	sk   string
	n    int
	held chan struct{}
	gate chan struct{}
}

func (g *gateDB) PutItem(ctx context.Context, in *dynamodb.PutItemInput, o ...func(*dynamodb.Options)) (*dynamodb.PutItemOutput, error) {
	sk, _ := in.Item["sk"].(*types.AttributeValueMemberS)
	g.mu.Lock()
	hit := sk != nil && g.sk != "" && sk.Value == g.sk && g.n < 3
	if hit {
		g.n++
	}
	n := g.n
	g.mu.Unlock()
	if !hit {
		return g.DB.PutItem(ctx, in, o...)
	}
	if n == 1 {
		if _, err := g.DB.PutItem(ctx, in, o...); err != nil {
			return nil, err
		}
		return nil, errors.New("answer lost")
	}
	if n == 2 {
		time.Sleep(200 * time.Millisecond)
		close(g.held)
		<-g.gate
	}
	return nil, errors.New("throttled")
}

type gatedHints struct {
	EmptyHints
	mu   sync.Mutex
	hold chan struct{}
	at   chan struct{}
}

func (h *gatedHints) MarkEmpty(ctx context.Context, m, v string, d time.Duration) {
	h.mu.Lock()
	hold := h.hold
	h.hold = nil
	h.mu.Unlock()
	if hold != nil {
		close(h.at)
		<-hold
	}
	h.EmptyHints.MarkEmpty(ctx, m, v, d)
}

func giveBackFixture(t *testing.T) (*fixture, *gateDB, *gatedHints, principal, []string) {
	db := ddblocal.Client(t)
	table, s3 := ddblocal.Table(t, db), fakes3.New(t)
	g := &gateDB{DB: db, held: make(chan struct{}), gate: make(chan struct{})}
	vc, err := coord.Open(context.Background(), coord.Config{Addr: vklocal.Addr(t), Prefix: vklocal.Prefix()}, metrics.New())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(vc.Close)
	h := &gatedHints{at: make(chan struct{})}
	f := newFixtureWith(t, nil, func(f *fixture) []Option {
		h.EmptyHints = vc.EmptyHints(nil, f.cfg.EmptySkipMax, metrics.New())
		return []Option{WithEmptyHints(h)}
	})
	f.newSt = func() store.Backend {
		st, err := dynamo.New(dynamo.Config{Table: table, Bucket: "blobs", DB: g, S3: s3.Client(), Now: f.clk.now})
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	f.restart()
	o := newPrincipal(1)
	f.register(o)
	var ids []string
	for range 3 {
		m, err := f.st.Deposit(context.Background(), o.mbx, "s", []byte("x"), time.Hour, store.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, m.ID)
	}
	g.sk = "L#" + ids[2]
	return f, g, h, o, ids
}

// A collector parked until another's leases end is woken when they are
// given back.
func TestGivenBackWakesParked(t *testing.T) {
	f, g, _, o, _ := giveBackFixture(t)
	a := make(chan int, 1)
	go func() { c, _ := f.do(req{method: "GET", path: "/v1/mailbox", signer: &o}); a <- c }()
	<-g.held
	b := make(chan int, 1)
	go func() { b <- len(f.collect(o, "?wait=20").Messages) }()
	waitFor(t, func() bool { return f.counter("relay_parked_collectors") > 0 })
	start := time.Now()
	close(g.gate)
	if code := <-a; code < 500 {
		t.Fatalf("the failed collect answered %d", code)
	}
	if n := <-b; n != 3 || time.Since(start) > 5*time.Second {
		t.Fatalf("the parked collector got %d messages after %v", n, time.Since(start))
	}
}

// An empty finding made while another collector held every message is void
// once that one gave them back, even if it is marked only afterwards.
func TestGivenBackVoidsLateFinding(t *testing.T) {
	f, g, h, o, _ := giveBackFixture(t)
	a := make(chan int, 1)
	go func() { c, _ := f.do(req{method: "GET", path: "/v1/mailbox", signer: &o}); a <- c }()
	<-g.held
	hold := make(chan struct{})
	h.mu.Lock()
	h.hold = hold
	h.mu.Unlock()
	b := make(chan int, 1)
	go func() { b <- len(f.collect(o, "").Messages) }()
	<-h.at
	close(g.gate)
	if code := <-a; code < 500 {
		t.Fatalf("the failed collect answered %d", code)
	}
	close(hold)
	if n := <-b; n != 0 {
		t.Fatalf("B got %d messages", n)
	}
	if n := len(f.collect(o, "?wait=1").Messages); n != 3 {
		t.Fatalf("the next long-poll got %d of 3 messages", n)
	}
}

// The same for a WebSocket's collect of a range.
func TestGivenBackRangeVoidsFinding(t *testing.T) {
	f, g, _, o, ids := giveBackFixture(t)
	a := make(chan error, 1)
	cctx, cancel := context.WithCancel(context.Background())
	go func() { _, _, err := f.s.collectRange(cctx, o.mbx, "", ids[2], 32); a <- err }()
	<-g.held
	if n := len(f.collect(o, "").Messages); n != 0 {
		t.Fatalf("B got %d messages", n)
	}
	cancel() // the session is gone: what it held is given back all the same
	close(g.gate)
	if err := <-a; err == nil {
		t.Fatal("the range collect did not fail")
	}
	if n := len(f.collect(o, "?wait=1").Messages); n != 3 {
		t.Fatalf("the next long-poll got %d of 3 messages", n)
	}
}
