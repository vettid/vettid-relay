// Package client is a small reference client for the VettID relay protocol,
// used by relayctl and the integration tests. It shows the client side of
// docs/RELAY-PROTOCOL.md: signing requests, minting deposit tokens,
// long-poll/WebSocket collect, acks, revocation and blobs. See
// docs/CLIENT-NOTES.md for guidance on production clients.
package relayclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"

	auth "github.com/vettid/vettid-relay/relayauth"
)

// Client talks to one relay as one principal (one relay keypair).
type Client struct {
	BaseURL     string             // e.g. https://relay.vettid.org (no trailing slash)
	Key         ed25519.PrivateKey // this principal's relay key
	HTTP        *http.Client
	Now         func() time.Time
	MaxAttempts int // attempts for 429/5xx/network errors (≥1); each retry is freshly signed
}

// New returns a client with sane defaults.
func New(baseURL string, key ed25519.PrivateKey) *Client {
	return &Client{
		BaseURL:     strings.TrimRight(baseURL, "/"),
		Key:         key,
		HTTP:        &http.Client{Timeout: 60 * time.Second},
		Now:         time.Now,
		MaxAttempts: 3,
	}
}

// PublicKey returns the raw public key.
func (c *Client) PublicKey() ed25519.PublicKey { return c.Key.Public().(ed25519.PublicKey) }

// PublicKeyB64 returns the canonical base64 public key (token `sub`).
func (c *Client) PublicKeyB64() string { return auth.EncodeKey(c.PublicKey()) }

// MailboxID returns this principal's mailbox id.
func (c *Client) MailboxID() string { return auth.MailboxID(c.PublicKey()) }

// Error is a relay error response (spec §7.1). Status is the HTTP
// response's: never read from the body (a body's "status" member does not
// replace it), so every 429 or 5xx check trusts the status line. The
// client also returns one, coded http_<status>, for an answer that is no
// relay error: a Register answered with a status other than 200 or 201,
// which may be under 400 (0 for a status line of 000), and a stream whose dial failed after an HTTP
// answer.
type Error struct {
	Status     int    `json:"-"`
	Code       string `json:"code"`
	Message    string `json:"message"`
	RetryAfter int    `json:"retry_after"`
	// Quota (protocol ≥ 0.9.2) says which quota a quota_exceeded
	// answers: QuotaToken, QuotaMailbox, QuotaMailboxBlobs or
	// QuotaSenderBlobs; empty from older relays.
	Quota string `json:"quota,omitempty"`
}

// The quota member of a quota_exceeded error (RELAY-PROTOCOL 0.9.2 §7.1).
// Only QuotaToken may be cured by a fresh token; the others are the
// recipient mailbox's storage, which only its owner can free.
const (
	QuotaToken        = "token"         // the token's quota
	QuotaMailbox      = "mailbox"       // the mailbox's message quota
	QuotaMailboxBlobs = "mailbox_blobs" // the mailbox's blob storage cap
	QuotaSenderBlobs  = "sender_blobs"  // this sender key's share of it
)

// QuotaOf returns the quota member of a quota_exceeded error ("" for any
// other error, or a relay older than 0.9.2).
func QuotaOf(err error) string {
	var e *Error
	if errors.As(err, &e) && e.Code == "quota_exceeded" {
		return e.Quota
	}
	return ""
}

func (e *Error) Error() string { return fmt.Sprintf("relay: %d %s: %s", e.Status, e.Code, e.Message) }

// IsCode reports whether err is a relay error with the given code.
func IsCode(err error, code string) bool {
	var e *Error
	return errors.As(err, &e) && e.Code == code
}

type request struct {
	method, path, query string
	body                []byte
	// stream, if set, is the body instead of body: size bytes from its
	// start, whose SHA-256 is streamHash (re-read from the start for
	// every attempt).
	stream      io.ReadSeeker
	size        int64
	streamHash  [32]byte
	token       string
	contentType string
	header      http.Header
	unsigned    bool // claim GETs are unauthenticated
}

// MaxRetrySleepSeconds is the longest retry_after (seconds) do waits out
// itself before its next attempt. A longer one is the caller's to wait:
// do returns that error at once, with its RetryAfter, so a call holds
// what its caller has reserved for it (a transfer slot, a lock) through
// no wait longer than this.
const MaxRetrySleepSeconds = 30

// do sends a signed request, retrying 429, 500–599 and transport errors with
// exponential backoff + jitter and honouring a retry_after of up to
// MaxRetrySleepSeconds (spec §7.2); a longer retry_after is returned at
// once, for the caller to schedule.
func (c *Client) do(ctx context.Context, r request) (*http.Response, error) {
	attempts := max(c.MaxAttempts, 1)
	var lastErr error
	for i := 0; i < attempts; i++ {
		if i > 0 {
			wait, _ := retryWait(lastErr, i)
			select {
			case <-time.After(wait):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		resp, err := c.once(ctx, r)
		if err == nil {
			return resp, nil
		}
		lastErr = err
		var e *Error
		if errors.As(err, &e) && !retried(e) {
			return nil, err
		}
		if _, ok := retryWait(err, i+1); !ok {
			return nil, err // a retry_after longer than MaxRetrySleepSeconds: the caller's
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, lastErr
}

// retried says whether do retries a relay error: a 429 or an HTTP 5xx
// (500–599). Other statuses are not retried: a client error, and a status
// of 600 or above, which is no HTTP status class a relay sends. Nor is a
// quota (429 too): it stays exceeded until a token is renewed or storage
// freed.
func retried(e *Error) bool {
	if e.Code == "quota_exceeded" {
		return false
	}
	return e.Status == http.StatusTooManyRequests || (e.Status >= 500 && e.Status <= 599)
}

// retryWait is the wait before attempt (1 for the second) after err: the
// relay's retry_after when it gives one of 1 to MaxRetrySleepSeconds
// seconds, else the backoff. ok is false for a retry_after past
// MaxRetrySleepSeconds, which do does not wait out. The seconds are compared before they are
// multiplied, so no retry_after can overflow time.Duration.
func retryWait(err error, attempt int) (wait time.Duration, ok bool) {
	var e *Error
	switch {
	case !errors.As(err, &e) || e.RetryAfter <= 0:
		return backoff(attempt), true
	case e.RetryAfter > MaxRetrySleepSeconds:
		return 0, false
	default:
		return time.Duration(e.RetryAfter)*time.Second + jitter(250*time.Millisecond), true
	}
}

func backoff(attempt int) time.Duration {
	d := 250 * time.Millisecond << min(attempt, 6)
	return d/2 + jitter(d/2)
}

// jitter spreads retries out; it is not security-relevant, so math/rand.
func jitter(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	return time.Duration(mrand.Int64N(int64(d)))
}

func (c *Client) once(ctx context.Context, r request) (*http.Response, error) {
	u := c.BaseURL + r.path
	if r.query != "" {
		u += "?" + r.query
	}
	req, err := http.NewRequestWithContext(ctx, r.method, u, bytes.NewReader(r.body))
	if err != nil {
		return nil, err
	}
	bodyHash := auth.BodyHash(r.body)
	switch {
	case r.stream != nil:
		if _, err := r.stream.Seek(0, io.SeekStart); err != nil {
			return nil, err
		}
		req.Body, req.ContentLength = io.NopCloser(io.LimitReader(r.stream, r.size)), r.size
		req.GetBody = nil
		bodyHash = r.streamHash
	case r.body == nil:
		req.Body, req.ContentLength = http.NoBody, 0
	}
	if !r.unsigned {
		auth.SetHeaders(req.Header, c.Key, r.method, req.URL.EscapedPath(), c.Now(), bodyHash)
	}
	for k, v := range r.header {
		req.Header[k] = v
	}
	if r.token != "" {
		req.Header.Set("Authorization", "VettID-Deposit "+r.token)
	}
	if r.contentType != "" {
		req.Header.Set("Content-Type", r.contentType)
	} else if r.body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		defer resp.Body.Close()
		e := &Error{Status: resp.StatusCode}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if json.Unmarshal(b, e) != nil || e.Code == "" {
			e.Code, e.Message = "http_"+strconv.Itoa(resp.StatusCode), strings.TrimSpace(string(b))
		}
		return nil, e
	}
	return resp, nil
}

func (c *Client) doJSON(ctx context.Context, r request, out any) (int, error) {
	resp, err := c.do(ctx, r)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if out != nil && resp.StatusCode != http.StatusNoContent {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			return resp.StatusCode, err
		}
	}
	return resp.StatusCode, nil
}

// Limits are the relay limits returned at registration (spec §6.1).
type Limits struct {
	MaxPayloadBytes             int64  `json:"max_payload_bytes"`
	MessageTTLSeconds           int64  `json:"message_ttl_seconds"`
	VisibilityTimeoutSeconds    int64  `json:"visibility_timeout_seconds"`
	MaxTokenLifetimeSeconds     int64  `json:"max_token_lifetime_seconds"`
	OpenTokenMaxLifetimeSeconds int64  `json:"open_token_max_lifetime_seconds"`
	MaxClaimBytes               int64  `json:"max_claim_bytes"`
	ClaimTTLSeconds             int64  `json:"claim_ttl_seconds"`
	MaxBlobBytes                *int64 `json:"max_blob_bytes,omitempty"`
	BlobTTLSeconds              *int64 `json:"blob_ttl_seconds,omitempty"`
	// Protocol ≥ 0.9.2, with blobs: a mailbox's blob storage cap, one
	// sender key's share of it, and how many blobs it may hold there.
	MaxMailboxBlobBytes *int64 `json:"max_mailbox_blob_bytes,omitempty"`
	MaxSenderBlobBytes  *int64 `json:"max_sender_blob_bytes,omitempty"`
	MaxSenderBlobs      *int64 `json:"max_sender_blobs,omitempty"`
	// Protocol ≥ 0.12.0 (§6.1): the relay reports tombstones at
	// registration. Only true counts; a relay without it says nothing
	// about tombstones (Registration.Tombstone).
	ReportsTombstones json.RawMessage `json:"reports_tombstones,omitempty"`
	// Protocol ≥ 0.14.0 (§6.1, §6.9.1): the relay offers code claims.
	// Only true counts (OffersPairCodes).
	PairCodes json.RawMessage `json:"pair_codes,omitempty"`
}

// Registration is the register response.
type Registration struct {
	MailboxID string `json:"mailbox_id"`
	Limits    Limits `json:"limits"`
	Created   bool   `json:"-"`
	// TokensNotBefore is the answer's tokens_not_before as sent; read it
	// with Tombstone.
	TokensNotBefore json.RawMessage `json:"tokens_not_before,omitempty"`
}

// Tombstone reads the answer's tombstone report (RELAY-PROTOCOL 0.12.0
// §6.1). reported is false when the relay doesn't report tombstones (no
// limits.reports_tombstones, or any value but true): the answer then says
// nothing about them. When reported, notBefore is the tombstone's
// tokens-not-before time, rounded up to the whole second, or zero when the
// relay holds no tombstone for the id. A tokens_not_before without the
// flag, or one that can't be parsed, counts as neither being there.
func (r Registration) Tombstone() (notBefore time.Time, reported bool) {
	return readTombstone(r.Limits.ReportsTombstones, r.TokensNotBefore)
}

// readTombstone reads a tombstone report: flag (only true counts) and
// field, tokens_not_before (RFC 3339, a fractional second rounded up).
func readTombstone(flagJSON, field json.RawMessage) (notBefore time.Time, reported bool) {
	var flag bool
	if json.Unmarshal(flagJSON, &flag) != nil || !flag {
		return time.Time{}, false
	}
	if len(field) == 0 {
		return time.Time{}, true
	}
	var s string
	if json.Unmarshal(field, &s) != nil {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, false
	}
	t = t.UTC()
	if w := t.Truncate(time.Second); w.Before(t) {
		t = w.Add(time.Second) // a fractional second is rounded up
	}
	return t, true
}

// Register registers (idempotently) this principal's mailbox.
func (c *Client) Register(ctx context.Context) (Registration, error) {
	body, _ := json.Marshal(map[string]string{"pubkey": c.PublicKeyB64()})
	resp, err := c.do(ctx, request{method: "POST", path: "/v1/register", body: body})
	if err != nil {
		return Registration{}, err
	}
	defer resp.Body.Close()
	if st := resp.StatusCode; st != http.StatusOK && st != http.StatusCreated {
		// The relay answers 201 for a new mailbox and 200 for one it has
		// (spec §6.1); any other status received is not a registration,
		// whatever its body (a status line of 000 is read as status 0).
		return Registration{}, &Error{Status: st, Code: "http_" + strconv.Itoa(st), Message: "register: unexpected status"}
	}
	var reg Registration
	if err := json.NewDecoder(resp.Body).Decode(&reg); err != nil {
		return Registration{}, err
	}
	reg.Created = resp.StatusCode == http.StatusCreated
	return reg, nil
}

// TokenOptions shape a minted deposit token.
type TokenOptions struct {
	TTL   time.Duration // default 30 days (spec: ≤ 30 d standing, ≤ 5 min one-shot)
	JTI   string        // default: random ULID-like id
	Quota *auth.Quota
	// OwnerDevice marks a token the mailbox owner mints for one of its
	// own devices (owner_device, protocol 0.9.2 §5.2): the relay keeps
	// room in the mailbox's blob storage for uploads under such tokens.
	// Never set it on a token for anyone else.
	OwnerDevice bool
}

// MintToken issues a deposit token for sender (base64 pubkey) to deposit
// into this principal's mailbox on the relay at audience.
func (c *Client) MintToken(senderB64, audience string, o TokenOptions) (string, error) {
	if o.TTL <= 0 {
		o.TTL = 30 * 24 * time.Hour
	}
	if o.JTI == "" {
		o.JTI = randomID()
	}
	// Backdate iat a little: the relay checks iat ≤ now strictly (§5.2).
	now := c.Now().UTC().Truncate(time.Second).Add(-tokenBackdate)
	return auth.MintToken(c.Key, auth.Claims{
		Iss: c.MailboxID(), Sub: senderB64, Aud: audience,
		Iat: now, Exp: now.Add(o.TTL), Jti: o.JTI, Scope: auth.ScopeDeposit, Quota: o.Quota,
		OwnerDevice: o.OwnerDevice,
	})
}

const tokenBackdate = 60 * time.Second // RELAY-PROTOCOL §5.2

// MintOpenToken issues a one-shot open token (spec §5.6) for first contact:
// whoever holds it may deposit exactly one message, signed with any key,
// which becomes that message's sender. ttl must not exceed the relay's
// open_token_max_lifetime_seconds (default 600 s); keep it as short as the
// use allows. The lifetime is measured from the backdated iat.
func (c *Client) MintOpenToken(audience string, ttl time.Duration, jti string) (string, error) {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	if jti == "" {
		jti = randomID()
	}
	now := c.Now().UTC().Truncate(time.Second)
	iat := now.Add(-min(tokenBackdate, ttl/2))
	return auth.MintToken(c.Key, auth.Claims{
		Iss: c.MailboxID(), Sub: auth.OpenSub, Aud: audience,
		Iat: iat, Exp: iat.Add(ttl), Jti: jti, Scope: auth.ScopeDepositOpen,
	})
}

// randomID returns a default token jti: 26 characters of Crockford
// base32 (ULID-shaped, 130 random bits) from crypto/rand. A jti is what a
// mailbox owner revokes and what a one-shot open token is spent by
// (RELAY-PROTOCOL §5.5, §5.6), so it must not be predictable.
func randomID() string {
	const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	b := make([]byte, 26)
	crand.Read(b) // never fails (crypto/rand, Go ≥ 1.24)
	for i := range b {
		b[i] = alphabet[b[i]&31] // 256 is a multiple of 32: unbiased
	}
	return string(b)
}

// Deposit deposits payload into mailboxID using token. Note: a retried
// deposit whose first attempt actually succeeded yields a second message
// with a new msg_id — dedupe at the E2E layer too (CLIENT-NOTES.md).
func (c *Client) Deposit(ctx context.Context, mailboxID, token string, payload []byte) (string, error) {
	body, _ := json.Marshal(map[string][]byte{"payload": payload})
	var out struct {
		MsgID string `json:"msg_id"`
	}
	_, err := c.doJSON(ctx, request{method: "POST", path: "/v1/mailbox/" + mailboxID, body: body, token: token}, &out)
	return out.MsgID, err
}

// Message is a collected message.
type Message struct {
	MsgID       string `json:"msg_id"`
	DepositedAt string `json:"deposited_at"`
	Sender      string `json:"sender"` // base64 relay key that signed the deposit
	JTI         string `json:"jti"`    // jti of the token used (protocol ≥ 0.4.0)
	Payload     []byte `json:"payload"`
}

// Collect long-polls this principal's mailbox (wait ≤ 25 s, max ≤ 100).
func (c *Client) Collect(ctx context.Context, wait time.Duration, max int) ([]Message, error) {
	q := url.Values{}
	q.Set("wait", strconv.Itoa(int(wait/time.Second)))
	if max > 0 {
		q.Set("max", strconv.Itoa(max))
	}
	var out struct {
		Messages []Message `json:"messages"`
	}
	_, err := c.doJSON(ctx, request{method: "GET", path: "/v1/mailbox", query: q.Encode()}, &out)
	return out.Messages, err
}

// Ack deletes a collected message (idempotent).
func (c *Client) Ack(ctx context.Context, msgID string) error {
	_, err := c.doJSON(ctx, request{method: "DELETE", path: "/v1/mailbox/" + msgID}, nil)
	return err
}

// DeleteMailbox deletes this principal's mailbox and everything in it
// (protocol ≥ 0.5.0, §6.10): messages, denylist, blobs and the claims it
// created. Afterwards deposits get mailbox_unknown. Idempotent: deleting a
// mailbox that does not exist succeeds. A relay older than 0.5.0 answers
// not_found (no such route).
func (c *Client) DeleteMailbox(ctx context.Context) error {
	_, err := c.doJSON(ctx, request{method: "DELETE", path: "/v1/mailbox"}, nil)
	return err
}

// Revocation is one denylist entry.
type Revocation struct {
	Kind  string `json:"kind"` // "jti" or "sub"
	Value string `json:"value"`
}

// Revoke adds entries to this mailbox's denylist.
func (c *Client) Revoke(ctx context.Context, entries ...Revocation) error {
	body, _ := json.Marshal(map[string][]Revocation{"revoke": entries})
	_, err := c.doJSON(ctx, request{method: "POST", path: "/v1/mailbox/denylist", body: body}, nil)
	return err
}

// Rotation is the rotate response.
type Rotation struct {
	MailboxID string `json:"mailbox_id"`
	// Protocol >= 0.13.0 (§6.7): the relay reports tombstones in this
	// answer. Only true counts (Rotation.Tombstone).
	ReportsTombstonesAtRotation json.RawMessage `json:"reports_tombstones_at_rotation,omitempty"`
	// TokensNotBefore is the answer's tokens_not_before as sent; read it
	// with Tombstone.
	TokensNotBefore json.RawMessage `json:"tokens_not_before,omitempty"`
}

// Tombstone reads the answer's tombstone report for the successor's id
// (RELAY-PROTOCOL 0.13.0 §6.7), as Registration.Tombstone reads a
// registration's: reported is false when the answer has no
// reports_tombstones_at_rotation, or any value but true, and then says
// nothing about tombstones (for a key used before, the rotation counts as
// a possible deletion). When reported, notBefore is the tombstone's
// tokens-not-before, rounded up to the whole second, or zero when the
// relay holds no tombstone for the id. A tokens_not_before without the
// marker, or one that can't be parsed, counts as neither being there.
func (r Rotation) Tombstone() (notBefore time.Time, reported bool) {
	return readTombstone(r.ReportsTombstonesAtRotation, r.TokensNotBefore)
}

// Rotate moves this mailbox to newKey and returns the answer: the new
// mailbox id and its tombstone report. The client keeps using the old key
// until the caller swaps c.Key.
func (c *Client) Rotate(ctx context.Context, newKey ed25519.PrivateKey) (Rotation, error) {
	proof := ed25519.Sign(newKey, []byte(c.MailboxID()))
	body, _ := json.Marshal(map[string]any{
		"new_pubkey":    auth.EncodeKey(newKey.Public().(ed25519.PublicKey)),
		"new_key_proof": proof,
	})
	var out Rotation
	_, err := c.doJSON(ctx, request{method: "POST", path: "/v1/mailbox/rotate", body: body}, &out)
	return out, err
}

// PutBlob uploads ciphertext to mailboxID (claim-check, spec §6.8).
func (c *Client) PutBlob(ctx context.Context, mailboxID, token string, ciphertext []byte) (blobID string, expires time.Time, err error) {
	var out struct {
		BlobID    string `json:"blob_id"`
		ExpiresAt string `json:"expires_at"`
	}
	_, err = c.doJSON(ctx, request{method: "PUT", path: "/v1/blob/" + mailboxID, body: ciphertext,
		token: token, contentType: "application/octet-stream"}, &out)
	if err != nil {
		return "", time.Time{}, err
	}
	expires, _ = time.Parse(time.RFC3339, out.ExpiresAt)
	return out.BlobID, expires, nil
}

// PutBlobFrom uploads size bytes of ciphertext read from body (from its
// start) to mailboxID without holding them in memory: body is read once to
// hash it for the request signature, then again (from the start, for each
// attempt) as the request body, with its Content-Length (which the relay
// requires, protocol 0.9.2). An upload refused for a quota is not retried
// (QuotaOf tells which).
func (c *Client) PutBlobFrom(ctx context.Context, mailboxID, token string, body io.ReadSeeker, size int64) (blobID string, expires time.Time, err error) {
	if _, err := body.Seek(0, io.SeekStart); err != nil {
		return "", time.Time{}, err
	}
	h := sha256.New()
	if n, err := io.Copy(h, io.LimitReader(body, size)); err != nil {
		return "", time.Time{}, err
	} else if n != size {
		return "", time.Time{}, fmt.Errorf("relayclient: blob body has %d bytes, not %d", n, size)
	}
	r := request{method: "PUT", path: "/v1/blob/" + mailboxID, stream: body, size: size, token: token, contentType: "application/octet-stream"}
	h.Sum(r.streamHash[:0])
	var out struct {
		BlobID    string `json:"blob_id"`
		ExpiresAt string `json:"expires_at"`
	}
	if _, err = c.doJSON(ctx, r, &out); err != nil {
		return "", time.Time{}, err
	}
	expires, _ = time.Parse(time.RFC3339, out.ExpiresAt)
	return out.BlobID, expires, nil
}

// BlobEntry is one blob in the owner's list of its mailbox's blobs.
type BlobEntry struct {
	BlobID    string `json:"blob_id"`
	Size      int64  `json:"size"`
	Sender    string `json:"sender,omitempty"` // the uploading relay key, if the relay returns it
	CreatedAt string `json:"created_at"`
	ExpiresAt string `json:"expires_at"`
}

// BlobPage is one page of the owner's list.
type BlobPage struct {
	Blobs     []BlobEntry `json:"blobs"`
	Next      string      `json:"next,omitempty"` // pass as after for the next page; empty on the last
	UsedBytes int64       `json:"used_bytes"`     // what the mailbox's blob storage holds (claims included)
	MaxBytes  int64       `json:"max_bytes"`      // its cap
}

// ListBlobs returns one page of this principal's mailbox's blobs, oldest
// first (protocol ≥ 0.9.2, POST /v1/blobs): up to max (1–500; 0 for the
// relay's default of 100) with ids after after ("" from the start). The
// paging parameters travel in the signed body.
func (c *Client) ListBlobs(ctx context.Context, after string, max int) (BlobPage, error) {
	q := map[string]any{}
	if after != "" {
		q["after"] = after
	}
	if max > 0 {
		q["max"] = max
	}
	body, _ := json.Marshal(q)
	var out BlobPage
	_, err := c.doJSON(ctx, request{method: "POST", path: "/v1/blobs", body: body}, &out)
	return out, err
}

// AllBlobs walks every page of the list.
func (c *Client) AllBlobs(ctx context.Context) ([]BlobEntry, error) {
	var all []BlobEntry
	after := ""
	for {
		p, err := c.ListBlobs(ctx, after, 500)
		if err != nil {
			return all, err
		}
		all = append(all, p.Blobs...)
		if p.Next == "" {
			return all, nil
		}
		after = p.Next
	}
}

// GetBlob fetches a blob deposited to this principal's mailbox.
func (c *Client) GetBlob(ctx context.Context, blobID string) ([]byte, error) {
	resp, err := c.do(ctx, request{method: "GET", path: "/v1/blob/" + blobID})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}

// DeleteBlob deletes a blob (idempotent).
func (c *Client) DeleteBlob(ctx context.Context, blobID string) error {
	_, err := c.doJSON(ctx, request{method: "DELETE", path: "/v1/blob/" + blobID}, nil)
	return err
}

// PutClaim leaves a single-fetch claim (spec §6.9) owned by this mailbox.
// ttl 0 uses the relay default (900 s, capped by claim_ttl_seconds).
func (c *Client) PutClaim(ctx context.Context, data []byte, ttl time.Duration) (claimID string, expires time.Time, err error) {
	path := "/v1/claim"
	if ttl > 0 {
		path += "/ttl/" + strconv.Itoa(int(ttl/time.Second)) // signed with the request (§4.1)
	}
	var out struct {
		ClaimID   string `json:"claim_id"`
		ExpiresAt string `json:"expires_at"`
	}
	_, err = c.doJSON(ctx, request{method: "PUT", path: path, body: data,
		contentType: "application/octet-stream"}, &out)
	if err != nil {
		return "", time.Time{}, err
	}
	expires, _ = time.Parse(time.RFC3339, out.ExpiresAt)
	return out.ClaimID, expires, nil
}

// GetClaim fetches (and thereby deletes) a claim. It is unauthenticated and
// NOT retried: a retry after a lost response would find the claim gone.
func (c *Client) GetClaim(ctx context.Context, claimID string) ([]byte, error) {
	resp, err := c.once(ctx, request{method: "GET", path: "/v1/claim/" + claimID, unsigned: true})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}

// DeleteClaim deletes a claim this mailbox created (idempotent).
func (c *Client) DeleteClaim(ctx context.Context, claimID string) error {
	_, err := c.doJSON(ctx, request{method: "DELETE", path: "/v1/claim/" + claimID}, nil)
	return err
}

// Stream is an open WebSocket collect session (spec §6.4).
type Stream struct{ conn *websocket.Conn }

// OpenStream opens a WebSocket collect session (owner-signed at upgrade).
func (c *Client) OpenStream(ctx context.Context) (*Stream, error) {
	const path = "/v1/mailbox/ws"
	h := http.Header{}
	auth.SetHeaders(h, c.Key, "GET", path, c.Now(), auth.BodyHash(nil))
	u := c.BaseURL + path
	switch {
	case strings.HasPrefix(u, "https://"):
		u = "wss://" + strings.TrimPrefix(u, "https://")
	case strings.HasPrefix(u, "http://"):
		u = "ws://" + strings.TrimPrefix(u, "http://")
	}
	conn, resp, err := websocket.Dial(ctx, u, &websocket.DialOptions{HTTPHeader: h, HTTPClient: c.HTTP})
	if err != nil {
		if resp != nil {
			return nil, &Error{Status: resp.StatusCode, Code: "http_" + strconv.Itoa(resp.StatusCode), Message: err.Error()}
		}
		return nil, err
	}
	conn.SetReadLimit(1 << 20)
	return &Stream{conn: conn}, nil
}

// Next blocks for the next pushed message.
func (s *Stream) Next(ctx context.Context) (Message, error) {
	_, data, err := s.conn.Read(ctx)
	if err != nil {
		return Message{}, err
	}
	var m Message
	return m, json.Unmarshal(data, &m)
}

// Ack acknowledges a message over the socket.
func (s *Stream) Ack(ctx context.Context, msgID string) error {
	b, _ := json.Marshal(map[string]string{"ack": msgID})
	return s.conn.Write(ctx, websocket.MessageText, b)
}

// Close closes the session.
func (s *Stream) Close() error { return s.conn.Close(websocket.StatusNormalClosure, "") }
