package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/oklog/ulid/v2"

	"github.com/vettid/vettid-relay/internal/config"
	"github.com/vettid/vettid-relay/internal/store"
	auth "github.com/vettid/vettid-relay/relayauth"
)

const (
	maxWait          = 25 * time.Second // spec §6.3 cap
	maxCollectMax    = 100              // spec §6.3 cap
	defaultCollect   = 32
	smallBodyLimit   = 16 << 10 // register / denylist / rotate / bodiless routes
	maxRevokePerCall = 100
	timeFormat       = "2006-01-02T15:04:05Z" // RFC 3339 UTC, second precision (spec examples)
)

// smallBodyTimeout is how long a small body (register, rotate, denylist,
// claim: at most smallBodyLimit) has to arrive. It is read before the
// request can be authenticated, so a client that announces one and stalls
// would otherwise hold its connection until the server's read timeout
// (minutes). 16 KiB in 10 s is 13 kbit/s.
const smallBodyTimeout = 10 * time.Second

// readBody reads the whole body, enforcing limit while reading (spec §8.5:
// size limits precede signature verification).
func (s *Server) readBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, *apiError) {
	if r.ContentLength > limit {
		return nil, fail(CodePayloadTooLarge)
	}
	// Small bodies are read before authentication: they get a deadline.
	// (A deposit's body is read after its token verified and keeps the
	// server's read timeout.)
	rc := http.NewResponseController(w)
	timed := r.ContentLength != 0 && limit <= smallBodyLimit && rc.SetReadDeadline(time.Now().Add(s.smallBodyTimeout)) == nil
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	var mbe *http.MaxBytesError
	switch {
	case errors.As(err, &mbe):
		return nil, fail(CodePayloadTooLarge)
	case err != nil:
		// The rest of the body is not coming (or not in time): close the
		// connection with the answer, or net/http waits for it once more.
		w.Header().Set("Connection", "close")
		return nil, fail(CodeBadRequest)
	}
	if timed {
		rc.SetReadDeadline(time.Time{})
	}
	return b, nil
}

// depositBodyLimit is the JSON envelope cap: base64 of the max payload plus
// headroom for {"payload":""} and whitespace.
func (s *Server) depositBodyLimit() int64 { return s.cfg.DepositBodyLimit() }

// network is the rate-limit key of the request's client network.
func (s *Server) network(r *http.Request) string { return rateKey(clientIP(r, s.cfg.TrustProxy)) }

func decodeJSON(b []byte, v any) bool {
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(v); err != nil || dec.More() {
		return false
	}
	return true
}

func setLog(w http.ResponseWriter, key string, v any) {
	if rec, ok := w.(*recorder); ok {
		rec.attrs = append(rec.attrs, key, v)
	}
}

// ---------------------------------------------------------------- register

// limitsBody is the registration limits object (spec §6.1), fields in the
// spec's order.
type limitsBody struct {
	MaxPayloadBytes             int64  `json:"max_payload_bytes"`
	MessageTTLSeconds           int64  `json:"message_ttl_seconds"`
	VisibilityTimeoutSeconds    int64  `json:"visibility_timeout_seconds"`
	MaxTokenLifetimeSeconds     int64  `json:"max_token_lifetime_seconds"`
	OpenTokenMaxLifetimeSeconds int64  `json:"open_token_max_lifetime_seconds"`
	MaxClaimBytes               int64  `json:"max_claim_bytes"`
	ClaimTTLSeconds             int64  `json:"claim_ttl_seconds"`
	MaxBlobBytes                *int64 `json:"max_blob_bytes,omitempty"`
	BlobTTLSeconds              *int64 `json:"blob_ttl_seconds,omitempty"`
	// 0.9.2 (§6.1, §6.8): a mailbox's blob storage cap, one sender key's
	// share of it in bytes and in blobs.
	MaxMailboxBlobBytes *int64 `json:"max_mailbox_blob_bytes,omitempty"`
	MaxSenderBlobBytes  *int64 `json:"max_sender_blob_bytes,omitempty"`
	MaxSenderBlobs      *int64 `json:"max_sender_blobs,omitempty"`
	// 0.12.0 (§6.1): registration answers report tombstones.
	ReportsTombstones bool `json:"reports_tombstones"`
	// 0.14.0 (§6.1, §6.9.1): the relay offers code claims (present only
	// when it does).
	PairCodes bool `json:"pair_codes,omitempty"`
}

type registerResponse struct {
	MailboxID string     `json:"mailbox_id"`
	Limits    limitsBody `json:"limits"`
	// TokensNotBefore (0.12.0, §6.1): while a tombstone for the id is
	// held, its tokens-not-before time, in whole seconds rounded up.
	TokensNotBefore string `json:"tokens_not_before,omitempty"`
}

type rotateResponse struct {
	MailboxID string `json:"mailbox_id"`
	// ReportsTombstonesAtRotation (0.13.0, §6.7) is in every rotate 200:
	// TokensNotBefore is then present exactly while a tombstone for the
	// successor's id is held, as at registration.
	ReportsTombstonesAtRotation bool   `json:"reports_tombstones_at_rotation"`
	TokensNotBefore             string `json:"tokens_not_before,omitempty"`
}

// wholeSecondUp is t rounded up to the whole second, as §6.1 reports a
// tombstone's tokens-not-before. Deposits take a token's iat in whole
// seconds (truncated) and compare it with the unrounded time (iat < t),
// which is the same as comparing with this.
func wholeSecondUp(t time.Time) time.Time {
	if r := t.Truncate(time.Second); r.Before(t) {
		return r.Add(time.Second)
	}
	return t
}

func (s *Server) limits() limitsBody {
	l := limitsBody{
		MaxPayloadBytes:          s.cfg.MaxPayloadBytes,
		MessageTTLSeconds:        int64(s.cfg.MessageTTL / time.Second),
		VisibilityTimeoutSeconds: int64(s.cfg.VisibilityTimeout / time.Second),

		MaxTokenLifetimeSeconds:     int64(s.cfg.MaxTokenLifetime / time.Second),
		OpenTokenMaxLifetimeSeconds: int64(s.cfg.OpenTokenMaxLifetime / time.Second),
		MaxClaimBytes:               s.cfg.MaxClaimBytes,
		ClaimTTLSeconds:             int64(s.cfg.ClaimTTL / time.Second),
		ReportsTombstones:           true,
		PairCodes:                   s.pc != nil && s.pc.current() != nil,
	}
	if s.cfg.BlobsEnabled {
		mb, ttl := s.cfg.MaxBlobBytes, int64(s.cfg.BlobTTL/time.Second)
		l.MaxBlobBytes, l.BlobTTLSeconds = &mb, &ttl
		cap, share, n := s.cfg.MailboxMaxBlobBytes, s.cfg.SenderBlobBytes(), s.cfg.MaxSenderBlobs
		l.MaxMailboxBlobBytes, l.MaxSenderBlobBytes, l.MaxSenderBlobs = &cap, &share, &n
	}
	return l
}

// POST /v1/register (spec §6.1)
func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	body, e := s.readBody(w, r, smallBodyLimit)
	if e != nil {
		s.writeError(w, e)
		return
	}
	sr, e := s.authorizeSigner(r, auth.BodyHash(body))
	if e != nil {
		s.writeError(w, e)
		return
	}
	var req struct {
		PubKey string `json:"pubkey"`
	}
	if !decodeJSON(body, &req) {
		s.writeError(w, fail(CodeBadRequest))
		return
	}
	pub, ok := auth.DecodeKey(req.PubKey)
	if !ok {
		s.writeError(w, fail(CodeBadRequest))
		return
	}
	// Proof of possession: the request must be signed by the key registered.
	if !bytes.Equal(pub, sr.Key) {
		s.writeError(w, fail(CodeSignatureInvalid))
		return
	}
	if e := s.allowKey(sr.Key); e != nil {
		s.writeError(w, e)
		return
	}
	id := auth.MailboxID(pub)
	// A new mailbox draws on its network's registration budget; registering
	// an existing one again (every vault does at unlock) does not. Only the
	// holder of the key gets this far, so the difference tells nobody
	// anything.
	if _, err := s.st.Mailbox(r.Context(), id); errors.Is(err, store.ErrNotFound) {
		if e := s.allowRegistration(r); e != nil {
			s.writeError(w, e)
			return
		}
	}
	// The tombstone comes from the registration itself, as deposits see
	// it: never from a cache or another process's stale view (§6.1).
	created, nb, err := s.st.Register(r.Context(), id, pub)
	if errors.Is(err, store.ErrBusy) {
		s.log.Warn("register deferred: the mailbox is busy", "err", err)
		s.writeError(w, busy())
		return
	}
	if err != nil {
		s.log.Error("register failed", "err", err)
		s.writeError(w, fail(CodeInternal))
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
		s.m.registrations.Inc()
	}
	resp := registerResponse{MailboxID: id, Limits: s.limits()}
	if !nb.IsZero() {
		resp.TokensNotBefore = wholeSecondUp(nb).UTC().Format(time.RFC3339)
	}
	writeJSON(w, status, resp)
}

// ----------------------------------------------------------------- deposit

// POST /v1/mailbox/{mailbox_id} (spec §6.2, validation order §5.3)
func (s *Server) handleDeposit(w http.ResponseWriter, r *http.Request) {
	// A declared length over the limit is refused without reading.
	if r.ContentLength > s.depositBodyLimit() {
		s.refuseUnread(w, r, fail(CodePayloadTooLarge))
		return
	}
	mailboxID := r.PathValue("mailbox_id")
	// §5.3 steps 1–6 need only headers: an unauthorized deposit is refused
	// before its body is read (as a blob upload is).
	da, e := s.authorizeDepositToken(r.Context(), r, mailboxID)
	if e != nil {
		s.refuseUnread(w, r, e)
		return
	}
	// The byte budgets. The token's sub names the sender's key, but the
	// mailbox owner wrote the token; the sender proves the key only with
	// the request signature (step 7), after the body. So before the body
	// the network's ceiling is charged with the declared length (after
	// steps 1–6, so an unauthorized deposit costs the network nothing)
	// and the key's budget is only looked at (an empty one is refused,
	// unread); the key is charged once the signature verified. Nobody can
	// spend another key's budget by naming it in a token. (An open
	// token's sender is known only from its signature: no look before.)
	network, charged := s.network(r), declaredLength(r, s.depositBodyLimit())
	if !da.claims.Open() {
		if e := s.keyReady(limKeyBytes, s.keyByteLimit, da.claims.Sub); e != nil {
			s.refuseUnread(w, r, e)
			return
		}
	}
	src, e := s.takeBytes(limBytes, s.byteLimit, network, charged)
	if e != nil {
		s.refuseUnread(w, r, e)
		return
	}
	// Whatever refuses the deposit from here on, nothing is stored: the
	// charges are given back.
	stored, keyCharged, sender := false, int64(0), ""
	defer func() {
		if !stored {
			s.refundBytes(limBytes, s.byteLimit, network, charged, src)
			if keyCharged > 0 {
				s.refundBytes(limKeyBytes, s.keyByteLimit, sender, keyCharged, 0)
			}
		}
	}()
	body, e := s.readBody(w, r, s.depositBodyLimit())
	if e != nil {
		s.writeError(w, e)
		return
	}
	sender, e = s.verifySender(r, da, auth.BodyHash(body)) // step 7
	if e != nil {
		s.writeError(w, e)
		return
	}
	// The sender is proved: its key's budget pays for the body, even into
	// debt (it has arrived).
	keyCharged = int64(len(body))
	s.forceBytes(limKeyBytes, s.keyByteLimit, sender, keyCharged)
	// The per-sender limit comes after step 7: a token without its
	// sender's key (a leaked one) cannot use up the sender's budget.
	if e := s.allowSender(senderRateKey(da)); e != nil {
		s.writeError(w, e)
		return
	}
	var req struct {
		Payload *string `json:"payload"`
	}
	if !decodeJSON(body, &req) || req.Payload == nil {
		s.writeError(w, fail(CodeBadRequest))
		return
	}
	if int64(base64.StdEncoding.DecodedLen(len(*req.Payload))) > s.cfg.MaxPayloadBytes+2 {
		s.writeError(w, fail(CodePayloadTooLarge))
		return
	}
	payload, err := auth.DecodeStd(*req.Payload)
	if err != nil {
		s.writeError(w, fail(CodeBadRequest))
		return
	}
	if int64(len(payload)) > s.cfg.MaxPayloadBytes {
		s.writeError(w, fail(CodePayloadTooLarge))
		return
	}
	// Step 8 (quota) is enforced atomically with the insert.
	msg, err := s.st.Deposit(r.Context(), mailboxID, sender, payload, s.cfg.MessageTTL, s.limitsFor(da, false))
	switch {
	case errors.Is(err, store.ErrTokenUsed):
		s.writeError(w, fail(CodeTokenUsed))
		return
	case errors.Is(err, store.ErrQuota): // token or mailbox
		s.writeError(w, quotaFail(err))
		return
	case errors.Is(err, store.ErrRevoked): // the mailbox was deleted and re-registered mid-request
		s.writeError(w, fail(CodeTokenRevoked))
		return
	case errors.Is(err, store.ErrNotFound): // mailbox reached its deletion time, or was deleted, mid-request
		s.writeError(w, fail(CodeMailboxUnknown))
		return
	case err != nil:
		s.log.Error("deposit failed", "err", err)
		s.writeError(w, fail(CodeInternal))
		return
	}
	stored = true
	s.notifyDeposit(r.Context(), mailboxID) // wake-on-deposit (§6.2), here and on other relay processes
	s.m.deposits.Inc()
	s.m.depositBytes.Add(int64(len(payload)))
	setLog(w, "msg_id", msg.ID)
	setLog(w, "size", len(payload))
	writeJSON(w, http.StatusCreated, map[string]string{"msg_id": msg.ID})
}

// senderRateKey keys the per-sender bucket: the bound sender's key, or the
// open token's jti (an open token is single-use, and its signer is anyone).
func senderRateKey(da *depositAuth) string {
	if da.claims.Open() {
		return "open:" + da.mailbox.ID + ":" + da.claims.Jti
	}
	return da.claims.Sub
}

func (s *Server) limitsFor(da *depositAuth, blob bool) store.Limits {
	l := store.Limits{TokenJTI: da.claims.Jti, TokenIssuedAt: da.claims.Iat, TokenExpires: da.claims.Exp, ConsumeJTI: da.claims.Open()}
	if blob {
		l.MailboxMaxBytes = s.cfg.MailboxMaxBlobBytes
	} else {
		l.MailboxMaxMsgs, l.MailboxMaxBytes = s.cfg.MailboxMaxMessages, s.cfg.MailboxMaxBytes
	}
	if q := da.claims.Quota; q != nil {
		l.TokenQuotaMsgs, l.TokenQuotaBytes = q.Msgs, q.Bytes
	}
	return l
}

// ----------------------------------------------------------------- collect

type wireMessage struct {
	MsgID       string `json:"msg_id"`
	DepositedAt string `json:"deposited_at"`
	Sender      string `json:"sender"`        // base64 key that signed the deposit (spec §6.3)
	JTI         string `json:"jti,omitempty"` // deposit token's jti (0.4.0; absent for older rows)
	Payload     []byte `json:"payload"`       // encoding/json: standard padded base64
}

func toWire(m store.Message) wireMessage {
	return wireMessage{MsgID: m.ID, DepositedAt: m.DepositedAt.UTC().Format(timeFormat), Sender: m.Sender, JTI: m.TokenJTI, Payload: m.Payload}
}

func parseCollectParams(r *http.Request) (wait time.Duration, max int, ok bool) {
	q := r.URL.Query()
	max = defaultCollect
	if v := q.Get("wait"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return 0, 0, false
		}
		wait = min(time.Duration(n)*time.Second, maxWait)
	}
	if v := q.Get("max"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return 0, 0, false
		}
		max = min(n, maxCollectMax)
	}
	return wait, max, true
}

// GET /v1/mailbox?wait=25&max=32 (spec §6.3)
func (s *Server) handleCollect(w http.ResponseWriter, r *http.Request) {
	body, e := s.readBody(w, r, smallBodyLimit)
	if e != nil {
		s.writeError(w, e)
		return
	}
	mb, e := s.authorizeOwner(r.Context(), r, auth.BodyHash(body))
	if e != nil {
		s.writeError(w, e)
		return
	}
	wait, max, ok := parseCollectParams(r)
	if !ok {
		s.writeError(w, fail(CodeBadRequest))
		return
	}
	if !s.hub.acquire(mb.ID, s.cfg.MaxCollectorsPerMailbox) {
		s.writeError(w, &apiError{code: CodeRateLimited, retryAfter: 1})
		return
	}
	defer s.hub.release(mb.ID)
	gone := s.hub.goneCh(mb.ID)
	if !s.stillRegistered(r.Context(), mb.ID) {
		s.writeError(w, fail(CodeMailboxUnknown)) // deleted since authorization
		return
	}

	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	parked := false
	defer func() {
		if parked {
			s.m.parked.Dec()
		}
	}()
	gen := s.forceGen.Load()
	start := time.Now() // the budget runs on the wall clock (a test clock may not move)
	contendedN := 0
	for {
		wake := s.hub.wait(mb.ID) // before leasing: no lost wakeups
		g := s.forceGen.Load()
		// A wait=0 collect always asks the store: the empty hint may hide
		// a deposit whose bump was lost (RELAY-PROTOCOL §6.3).
		msgs, next, err := s.collectOnce(r.Context(), mb.ID, max, g != gen || wait == 0)
		contended := errors.Is(err, store.ErrContended)
		if !contended {
			gen = g // a forced re-read is spent only by an attempt that read the mailbox through
		}
		if contended {
			// Other collectors won every candidate tried, and more may
			// wait: never an empty answer (§6.3). A wait=0 collect tries
			// again within contendedBudget, then answers rate_limited; a
			// waiting one parks briefly and tries again.
			if wait == 0 {
				if time.Since(start) >= contendedBudget {
					s.writeError(w, &apiError{code: CodeRateLimited, retryAfter: 1})
					return
				}
				select {
				case <-time.After(contendedDelay()):
					continue
				case <-gone: // the owner deleted the mailbox (§6.10): terminal
					s.writeError(w, fail(CodeMailboxUnknown))
					return
				case <-s.drainCtx.Done(): // shutting down: busy, not empty
					s.writeError(w, &apiError{code: CodeRateLimited, retryAfter: 1})
					return
				case <-r.Context().Done():
					return
				}
			}
			// A long-poll backs off, doubling from 50 ms to about 1 s.
			err, next = nil, s.now().Add(contendedBackoff(contendedN))
			contendedN++
		}
		if err != nil {
			if r.Context().Err() != nil {
				return
			}
			s.log.Error("lease failed", "err", err)
			s.writeError(w, fail(CodeInternal))
			return
		}
		if len(msgs) > 0 || wait == 0 {
			s.respondMessages(w, msgs)
			return
		}
		if !parked {
			parked = true
			s.m.parked.Inc()
		}
		// Also wake when a leased-but-unacked message becomes visible again.
		var leaseC <-chan time.Time
		var leaseT *time.Timer
		if !next.IsZero() {
			leaseT = time.NewTimer(max0(next.Sub(s.now())) + 5*time.Millisecond)
			leaseC = leaseT.C
		}
		done := false
		select {
		case <-wake:
		case <-leaseC:
		case <-gone: // the owner deleted the mailbox (§6.10): terminal
			s.writeError(w, fail(CodeMailboxUnknown))
			done = true
		case <-deadline.C:
			s.endPoll(w, contended)
			done = true
		case <-s.drainCtx.Done():
			s.endPoll(w, contended) // shutting down: release the client now
			done = true
		case <-r.Context().Done():
			done = true
		}
		if leaseT != nil {
			leaseT.Stop()
		}
		if done {
			return
		}
	}
}

// endPoll ends a long-poll that found nothing by its deadline or at
// shutdown. When its last attempt lost every candidate to other collectors,
// messages may still wait unleased, so it is never answered empty (§6.3):
// it fails rate_limited, as a contended wait=0 collect does, and the
// client tries again.
func (s *Server) endPoll(w http.ResponseWriter, contended bool) {
	if contended {
		s.writeError(w, &apiError{code: CodeRateLimited, retryAfter: 1})
		return
	}
	s.respondMessages(w, nil)
}

func max0(d time.Duration) time.Duration {
	if d < 0 {
		return 0
	}
	return d
}

func (s *Server) respondMessages(w http.ResponseWriter, msgs []store.Message) {
	out := make([]wireMessage, 0, len(msgs))
	for _, m := range msgs {
		out = append(out, toWire(m))
	}
	s.m.collects.Inc()
	s.m.collected.Add(int64(len(out)))
	setLog(w, "count", len(out))
	writeJSON(w, http.StatusOK, map[string][]wireMessage{"messages": out})
}

// --------------------------------------------------------------------- ack

// DELETE /v1/mailbox/{msg_id} (spec §6.5)
func (s *Server) handleAck(w http.ResponseWriter, r *http.Request) {
	body, e := s.readBody(w, r, smallBodyLimit)
	if e != nil {
		s.writeError(w, e)
		return
	}
	mb, e := s.authorizeOwner(r.Context(), r, auth.BodyHash(body))
	if e != nil {
		s.writeError(w, e)
		return
	}
	msgID := r.PathValue("msg_id")
	if e := s.ack(r.Context(), mb.ID, msgID); e != nil {
		s.writeError(w, e)
		return
	}
	setLog(w, "msg_id", logID(msgID))
	w.WriteHeader(http.StatusNoContent)
}

// validID reports whether s is an id as the relay issues them for messages
// and blobs: a ULID in its canonical form (26 characters of Crockford
// base32, upper case). Nothing else can name a stored item, so nothing
// else is passed to the store or written to the log.
func validID(s string) bool {
	id, err := ulid.ParseStrict(s)
	return err == nil && id.String() == s
}

// logID is the value logged for a caller-supplied message or blob id: the
// id itself when it is well-formed, a fixed word otherwise. The path
// segment is the caller's text, of any length and content, until it has
// been checked.
func logID(s string) string {
	if validID(s) {
		return s
	}
	return "invalid"
}

// ack is shared by DELETE and WebSocket ack frames. Spec §6.5 (0.3.0):
// always success — whether the message existed, was already acked, or
// belongs to another mailbox (then nothing happens) — so ack cannot be used
// to probe which message ids exist.
func (s *Server) ack(ctx context.Context, mailbox, msgID string) *apiError {
	if !validID(msgID) {
		return nil // cannot exist: nothing to ask the store
	}
	deleted, err := s.st.Ack(ctx, mailbox, msgID)
	if err != nil {
		s.log.Error("ack failed", "err", err)
		return fail(CodeInternal)
	}
	if deleted {
		s.m.acks.Inc()
	}
	return nil
}

// ---------------------------------------------------------------- denylist

// denylistRetention is how long a denylist entry must live (spec §5.5):
// every token it could match has iat ≤ now and a lifetime bounded by the
// caps (sender-bound or open), so it expires within the larger cap; a
// margin covers the freshness window. The caps are the largest the relay
// has ever advertised (cfg.RetentionLifetime, §6.10), not only the current
// ones: tokens minted under an older, larger limit are still live.
func denylistRetention(cfg config.Config) time.Duration {
	return max(cfg.MaxTokenLifetime, cfg.OpenTokenMaxLifetime, cfg.RetentionLifetime) + auth.FreshnessWindow + time.Minute
}

// retentionCfg is s.cfg with RetentionLifetime raised to the mark stored
// now: another process may have raised it since this one started (a
// rollout that raises the limits), and an entry written with this
// process's older mark would expire while tokens minted under the new
// limits still live (§6.10, §5.5). Deletions and revocations are rare, so
// they pay one store read; a missing mark fails them closed. A store that
// keeps no mark at all (not a LifetimeMarker) keeps s.cfg.
func (s *Server) retentionCfg(ctx context.Context) (config.Config, error) {
	cfg := s.cfg
	if m, ok := s.st.(store.LifetimeMarker); ok {
		mark, err := m.LifetimeMark(ctx) // raised at start: a read is enough
		if err != nil {
			return cfg, err
		}
		cfg.RetentionLifetime = max(cfg.RetentionLifetime, mark)
	}
	return cfg, nil
}

// TombstonePolicy is the tombstone a mailbox leaves when it ends (§6.10;
// §6.7 for one removed at the end of its rotation grace): tokens issued
// before the end plus the freshness window are refused if its key
// registers again, for the denylist retention after that. The stores take
// it for the mailboxes they remove themselves.
func TombstonePolicy(cfg config.Config) store.TombstonePolicy {
	return store.TombstonePolicy{Margin: auth.FreshnessWindow, Retention: denylistRetention(cfg)}
}

// POST /v1/mailbox/denylist (spec §5.5)
func (s *Server) handleDenylist(w http.ResponseWriter, r *http.Request) {
	body, e := s.readBody(w, r, smallBodyLimit)
	if e != nil {
		s.writeError(w, e)
		return
	}
	mb, e := s.authorizeOwner(r.Context(), r, auth.BodyHash(body))
	if e != nil {
		s.writeError(w, e)
		return
	}
	var req struct {
		Revoke []struct {
			Kind  string `json:"kind"`
			Value string `json:"value"`
		} `json:"revoke"`
	}
	if !decodeJSON(body, &req) || len(req.Revoke) > maxRevokePerCall {
		s.writeError(w, fail(CodeBadRequest))
		return
	}
	entries := make([]store.DenyEntry, 0, len(req.Revoke))
	for _, rv := range req.Revoke {
		switch rv.Kind {
		case "jti":
			if rv.Value == "" || len(rv.Value) > auth.MaxJTILen {
				s.writeError(w, fail(CodeBadRequest))
				return
			}
			entries = append(entries, store.DenyEntry{Kind: "jti", Value: rv.Value})
		case "sub":
			k, ok := auth.DecodeKey(rv.Value)
			if !ok {
				s.writeError(w, fail(CodeBadRequest))
				return
			}
			entries = append(entries, store.DenyEntry{Kind: "sub", Value: auth.EncodeKey(k)})
		default:
			s.writeError(w, fail(CodeBadRequest))
			return
		}
	}
	rcfg, err := s.retentionCfg(r.Context())
	if err != nil {
		// Fail closed: a revocation written with a shorter retention than
		// a live token's lifetime would let it work again; the owner retries.
		s.log.Error("denylist update failed: lifetime mark", "err", err)
		s.writeError(w, fail(CodeInternal))
		return
	}
	exp := s.now().Add(denylistRetention(rcfg))
	switch err := s.st.AddDenylist(r.Context(), mb.ID, entries, exp, s.cfg.MailboxMaxDenylist); {
	case errors.Is(err, store.ErrQuota):
		s.writeError(w, fail(CodeQuotaExceeded))
		return
	case errors.Is(err, store.ErrNotFound): // deleted mid-request
		s.writeError(w, fail(CodeMailboxUnknown))
		return
	case err != nil:
		s.log.Error("denylist update failed", "err", err)
		s.writeError(w, fail(CodeInternal))
		return
	}
	s.m.revocations.Add(int64(len(entries)))
	setLog(w, "count", len(entries))
	w.WriteHeader(http.StatusNoContent)
}

// ------------------------------------------------------------------ rotate

// POST /v1/mailbox/rotate (spec §6.7)
func (s *Server) handleRotate(w http.ResponseWriter, r *http.Request) {
	body, e := s.readBody(w, r, smallBodyLimit)
	if e != nil {
		s.writeError(w, e)
		return
	}
	mb, e := s.authorizeOwner(r.Context(), r, auth.BodyHash(body))
	if e != nil {
		s.writeError(w, e)
		return
	}
	var req struct {
		NewPubKey   string `json:"new_pubkey"`
		NewKeyProof string `json:"new_key_proof"`
	}
	if !decodeJSON(body, &req) {
		s.writeError(w, fail(CodeBadRequest))
		return
	}
	newPub, ok := auth.DecodeKey(req.NewPubKey)
	if !ok || bytes.Equal(newPub, mb.PubKey) {
		s.writeError(w, fail(CodeBadRequest))
		return
	}
	proof, err := auth.DecodeStd(req.NewKeyProof)
	// The proof is an Ed25519 signature by the new key over the ASCII bytes
	// of the current mailbox_id.
	if err != nil || len(proof) != ed25519.SignatureSize || !ed25519.Verify(newPub, []byte(mb.ID), proof) {
		s.writeError(w, fail(CodeSignatureInvalid))
		return
	}
	// The successor is a new mailbox: it draws on the registration budget.
	if e := s.allowRegistration(r); e != nil {
		s.writeError(w, e)
		return
	}
	newID := auth.MailboxID(newPub)
	// The tombstone comes from the rotation itself, as deposits see it:
	// never from a cache or another process's stale view (§6.7).
	nb, err := s.st.Rotate(r.Context(), mb.ID, newID, newPub, s.now().Add(s.cfg.RotationGrace))
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.writeError(w, fail(CodeMailboxUnknown))
		return
	case errors.Is(err, store.ErrBusy):
		s.log.Warn("rotate deferred: the successor is busy", "err", err)
		s.writeError(w, busy())
		return
	case err != nil:
		s.log.Error("rotate failed", "err", err)
		s.writeError(w, fail(CodeInternal))
		return
	}
	s.m.rotations.Inc()
	resp := rotateResponse{MailboxID: newID, ReportsTombstonesAtRotation: true}
	if !nb.IsZero() {
		resp.TokensNotBefore = wholeSecondUp(nb).UTC().Format(time.RFC3339)
	}
	writeJSON(w, http.StatusOK, resp)
}
