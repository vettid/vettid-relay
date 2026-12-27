package api

import (
	"context"
	"errors"
	"math/rand/v2"
	"time"

	"github.com/vettid/vettid-relay/internal/store"

	auth "github.com/vettid/vettid-relay/relayauth"
)

// The relay keeps three kinds of short-lived coordination state outside the
// store: the signature replay cache (§4.1), rate-limit buckets (§7.2) and
// wake-on-deposit signals (§6.2). One relay process keeps them in memory (the
// defaults). Several processes sharing one store must share them too, or a
// request replayed to another process would pass, limits would multiply by
// the process count, and a collector parked on one process would not wake
// for a deposit taken by another. internal/coord implements them on Valkey.

// ReplayGuard records a verified signed request and rejects a duplicate
// (auth.ErrReplay). auth.ErrReplayCacheFull means "cannot record right now":
// the request is shed with 429 rate_limited rather than admitted unchecked.
type ReplayGuard interface {
	Check(sr auth.SignedRequest, now time.Time) error
}

// RateLimiter is a keyed token bucket: Allow consumes one token, or reports
// how long until one is available.
type RateLimiter interface {
	Allow(key string, now time.Time) (bool, time.Duration)
}

// WakeBus carries wake-on-deposit signals between relay processes. Publish
// must not block on the network for long; a lost signal only delays
// delivery (collectors re-check the store on every wake-up, at the end of
// each long-poll and periodically on WebSockets), it never loses a message.
type WakeBus interface {
	Publish(mailbox string)
}

// GoneBus is implemented by a WakeBus that also tells other processes
// about deleted mailboxes (they call Server.MailboxGone). Like wake
// signals, a lost one only delays: other processes stop resolving the
// mailbox when their cache entry expires, and the store refuses writes to
// it from the start.
type GoneBus interface {
	PublishGone(mailbox string)
}

// EmptyHints lets collectors skip the store query for mailboxes known to be
// empty (internal/coord.EmptyHints documents the invariant). The API keeps
// its side of the contract: Bump after every committed deposit (and
// after a collect that gave its leases back) and before its wake signal; register for wake-ups before Check; MarkEmpty only with
// the version Check returned before the store query; force a real query
// after any WakeAll.
type EmptyHints interface {
	Bump(ctx context.Context, mailbox string) error
	Check(ctx context.Context, mailbox string) (version string, emptyFor time.Duration, err error)
	MarkEmpty(ctx context.Context, mailbox, version string, validFor time.Duration)
	Clear(ctx context.Context, mailbox string)
}

// WithEmptyHints enables skipping store queries for known-empty mailboxes.
func WithEmptyHints(h EmptyHints) Option { return func(s *Server) { s.hints = h } }

// WithReplayGuard replaces the in-memory replay cache.
func WithReplayGuard(g ReplayGuard) Option { return func(s *Server) { s.replay = g } }

// Limiters are the rate limiters that several relay processes share (nil
// keeps the in-memory default for that one).
type Limiters struct {
	Address  RateLimiter // flood guard per client network
	Key      RateLimiter // per authenticated key
	Sender   RateLimiter // per sender key
	Register RateLimiter // new mailboxes per client network
	Claim    RateLimiter // unauthenticated claim GETs per client network

	// The byte budgets' network ceilings (limits 11 and 12), relay-wide
	// (0.9.4). The per-key byte budgets stay per process:
	// keys are bounded by these ceilings.
	Bytes     ByteLimiter // deposit and claim bytes per client network
	BlobBytes ByteLimiter // blob upload and download bytes per client network

	// CodeRedeem makes limit 14's budgets (code redeems per IPv4 address
	// and IPv6 /64, /48 and /32, §7.2), counted in requests; the relay
	// chooses the names and numbers.
	CodeRedeem func(name string, perSec float64, burst int) ByteLimiter
}

// WithRateLimiters replaces in-memory limiters with shared ones.
func WithRateLimiters(l Limiters) Option {
	return func(s *Server) {
		if l.Address != nil {
			s.ipLimit = l.Address
		}
		if l.Key != nil {
			s.keyLimit = l.Key
		}
		if l.Sender != nil {
			s.subLimit = l.Sender
		}
		if l.Register != nil {
			s.regLimit = l.Register
		}
		if l.Claim != nil {
			s.claimLimit = l.Claim
		}
		if l.Bytes != nil {
			s.byteLimit = l.Bytes
		}
		if l.BlobBytes != nil {
			s.blobByteLimit = l.BlobBytes
		}
		if l.CodeRedeem != nil && s.pc != nil {
			s.pc.limiters(l.CodeRedeem)
		}
	}
}

// WithSmallBodyTimeout replaces how long a small request body has to
// arrive (tests).
func WithSmallBodyTimeout(d time.Duration) Option {
	return func(s *Server) { s.smallBodyTimeout = d }
}

// WithBlobPaceWindow replaces the period in which a blob body must move
// cfg.BlobPaceBytes (tests).
func WithBlobPaceWindow(d time.Duration) Option {
	return func(s *Server) { s.blobPaceWindow = d }
}

// WithBlobCommitTimeout bounds a blob upload's commit, and apart its
// cleanup after a failed one (default 30 s; tests).
func WithBlobCommitTimeout(d time.Duration) Option {
	return func(s *Server) { s.blobCommitWait = d }
}

// WithWakeBus publishes every deposit's mailbox to other relay processes.
// Signals they publish are delivered here through Server.Wake.
func WithWakeBus(b WakeBus) Option { return func(s *Server) { s.bus = b } }

// Wake wakes collectors parked on mailbox in this process (called for wake
// signals received from other processes).
func (s *Server) Wake(mailbox string) { s.hub.notify(mailbox) }

// WakeAll wakes every collector parked in this process so each re-checks the
// store. Called when cross-process signals may have been missed (the bus
// reconnected) and periodically while the bus is down.
func (s *Server) WakeAll() {
	s.forceGen.Add(1) // every woken collector queries the store for real
	s.hub.notifyAll()
}

// notifyDeposit records a committed deposit for the empty hints, then wakes
// local collectors immediately and tells other processes (in that order: a
// woken collector must see the new version).
func (s *Server) notifyDeposit(ctx context.Context, mailbox string) {
	if s.hints != nil {
		if err := s.hints.Bump(context.WithoutCancel(ctx), mailbox); err != nil {
			s.log.Warn("empty-hint bump failed; collectors may skip this deposit until their hint expires", "err", err)
		}
	}
	s.hub.notify(mailbox)
	if s.bus != nil {
		s.bus.Publish(mailbox)
	}
}

// collectOnce is one collect attempt for a registered collector (it must
// have obtained its hub wait channel first). Unless force is set, a mailbox
// the hints know to be empty is not queried: it returns no messages and the
// time at which the hint expires, so the caller re-checks then. Otherwise it
// queries the store and updates the hint.
func (s *Server) collectOnce(ctx context.Context, mailbox string, max int, force bool) ([]store.Message, time.Time, error) {
	version, haveVersion := "", false
	if s.hints != nil {
		v, emptyFor, err := s.hints.Check(ctx, mailbox)
		if err == nil {
			if emptyFor > 0 && !force {
				s.m.storeSkips.Inc()
				return nil, s.now().Add(emptyFor), nil
			}
			version, haveVersion = v, true
		}
	}
	s.m.storeQueries.Inc()
	msgs, next, err := s.st.Collect(ctx, mailbox, max, s.cfg.VisibilityTimeout)
	if err != nil {
		// With ErrContended, other collectors won every candidate tried, and
		// more may wait: not empty. No hint is marked; the caller tries
		// again (contendedDelay) and never answers a wait=0 collect empty.
		s.collectFailed(ctx, mailbox, err)
		return nil, time.Time{}, err
	}
	if !haveVersion {
		return msgs, next, nil
	}
	switch {
	case len(msgs) > 0:
		s.hints.Clear(ctx, mailbox)
	case next.IsZero():
		s.hints.MarkEmpty(ctx, mailbox, version, s.cfg.EmptySkipMax)
	default: // trust the finding only until a leased message can reappear
		s.hints.MarkEmpty(ctx, mailbox, version, next.Sub(s.now()))
	}
	return msgs, next, nil
}

// collectRange is a collect attempt for the messages of mailbox with
// after < id <= upTo (an empty upTo: no upper bound). It always asks the
// store and leaves the empty hints alone: they speak of a whole mailbox,
// and what part of one holds says nothing new about the rest (a hint is
// already void from the moment a message is deposited or a lease ends).
func (s *Server) collectRange(ctx context.Context, mailbox, after, upTo string, max int) ([]store.Message, time.Time, error) {
	s.m.storeQueries.Inc()
	msgs, next, err := s.st.CollectRange(ctx, mailbox, after, upTo, max, s.cfg.VisibilityTimeout)
	if err != nil {
		s.collectFailed(ctx, mailbox, err) // as collectOnce: the caller tries again
	}
	return msgs, next, err
}

// collectFailed follows a collect the store failed: it gave back the
// leases it had taken, so messages may be there again before those leases
// would have ended. A new version voids every empty finding that trusts
// them, one that another collector has yet to mark included (Clear would
// let that one in), and collectors parked until then are woken, here and
// on other processes. After ErrContended nobody is woken: the caller is
// parked itself, and tries again by its own backoff.
func (s *Server) collectFailed(ctx context.Context, mailbox string, err error) {
	if s.hints != nil {
		if err := s.hints.Bump(context.WithoutCancel(ctx), mailbox); err != nil {
			s.log.Warn("empty-hint bump failed; collectors may skip messages given back until their hint expires", "err", err)
		}
	}
	if errors.Is(err, store.ErrContended) {
		s.m.contended.Inc()
		return
	}
	s.hub.notify(mailbox)
	if s.bus != nil {
		s.bus.Publish(mailbox)
	}
}

// contendedDelay is how soon a collect that lost every candidate to other
// collectors tries again: 50 to 150 ms, jittered so that contending
// collectors spread out.
func contendedDelay() time.Duration {
	return 50*time.Millisecond + rand.N(100*time.Millisecond)
}

// contendedBackoff is the n-th wait of a long-poll that keeps losing every
// candidate: 50 ms doubling to 1 s, jittered.
func contendedBackoff(n int) time.Duration {
	d := 50 * time.Millisecond << min(n, 5)
	d = min(d, time.Second)
	return d/2 + rand.N(d/2+1)
}

// contendedBudget is how long a wait=0 collect keeps trying while
// contended before it answers rate_limited (never empty: RELAY-PROTOCOL
// §6.3).
const contendedBudget = time.Second
