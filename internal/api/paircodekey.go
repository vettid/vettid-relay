package api

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/vettid/vettid-relay/internal/config"
	"github.com/vettid/vettid-relay/internal/metrics"
	"github.com/vettid/vettid-relay/internal/paircode"
)

// The pair-code key from Secrets Manager (RELAY_PAIR_CODE_KEY_SECRET_ARN):
// read at start, then every config.PairCodeKeyReread. Until a read
// succeeds, pair codes are off (no pair_codes in limits; the routes answer
// 404 not_found). Once a key is in use, a failed read keeps it, and a
// changed key takes over: code claims filed under the old key id can no
// longer be redeemed.

// PairCodeKeySource reads the key, or returns no key and the kind of
// failure (never the value, never an error's text).
type PairCodeKeySource func(ctx context.Context) (config.Secret, string)

// pairCodeKeyVar is the variable the log lines name.
const pairCodeKeyVar = "RELAY_PAIR_CODE_KEY_SECRET_ARN"

// pcSource is the key's source and the state of its last read.
type pcSource struct {
	read       PairCodeKeySource
	start      context.Context // the first read's context
	every      time.Duration   // config.PairCodeKeyReread; shorter in tests
	unreadable atomic.Bool     // the last read failed
}

// WithPairCodeKeySource reads the pair-code key with read (the secret of
// RELAY_PAIR_CODE_KEY_SECRET_ARN; cmd/relay). Only with that variable
// set: a key from RELAY_PAIR_CODE_KEY_FILE or RELAY_PAIR_CODE_KEY wins.
// The first read, in New, runs under start (a stop at start cuts it
// short); the later ones until Close.
func WithPairCodeKeySource(start context.Context, read PairCodeKeySource) Option {
	return func(s *Server) { s.pcSrc = &pcSource{read: read, start: start, every: config.PairCodeKeyReread} }
}

// WithPairCodeKeyReread replaces how often the key is read again (tests).
// Applied after WithPairCodeKeySource.
func WithPairCodeKeyReread(d time.Duration) Option {
	return func(s *Server) {
		if s.pcSrc != nil {
			s.pcSrc.every = d
		}
	}
}

// startPairCodeKey reads the key once now, then every
// config.PairCodeKeyReread, if the relay reads it from Secrets Manager.
func (s *Server) startPairCodeKey(reg *metrics.Registry) {
	if s.pc == nil || s.cfg.PairCodeKeySecretARN == "" {
		return
	}
	if s.pcSrc == nil {
		s.log.Warn("pair codes are off: key unreadable", "var", pairCodeKeyVar, "kind", "no reader")
		return
	}
	reg.GaugeFunc("relay_pair_code_key_unreadable", "1 while the last read of the pair-code key secret failed.", func() int64 {
		if s.pcSrc.unreadable.Load() {
			return 1
		}
		return 0
	})
	reg.GaugeFunc("relay_pair_codes_on", "1 while the relay offers pair codes (it holds a pair-code key).", func() int64 {
		if s.pc.current() != nil {
			return 1
		}
		return 0
	})
	first := s.pcSrc.start
	if first == nil {
		first = s.bgCtx
	}
	s.readPairCodeKey(first)
	s.every(s.pcSrc.every, func(time.Time) { s.readPairCodeKey(s.bgCtx) })
}

// readPairCodeKey reads the key once and puts it in use, or says why not.
// A read that a stop cut short changes nothing and says nothing.
func (s *Server) readPairCodeKey(ctx context.Context) {
	k, kind := s.pcSrc.read(ctx)
	if ctx.Err() != nil {
		return
	}
	if b := k.Bytes(); len(b) == paircode.KeySize {
		s.pcSrc.unreadable.Store(false)
		old, changed := s.pc.setKey(b)
		switch {
		case !changed:
		case old == "":
			s.log.Info("pair codes are on", "key_id", s.pc.current().keyID)
		default:
			s.log.Warn("pair-code key changed: code claims under the old key id can no longer be redeemed",
				"old_key_id", old, "key_id", s.pc.current().keyID)
		}
		return
	}
	if kind == "" {
		kind = "no key" // a source that returned neither
	}
	s.pcSrc.unreadable.Store(true)
	if cur := s.pc.current(); cur != nil {
		s.log.Warn("pair-code key not read again: the key in use stays", "var", pairCodeKeyVar, "kind", kind, "key_id", cur.keyID)
		return
	}
	s.log.Warn("pair codes are off: key unreadable", "var", pairCodeKeyVar, "kind", kind)
}
