package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/internal/config"
	"github.com/vettid/vettid-relay/internal/paircode"
	"github.com/vettid/vettid-relay/internal/ratelimit"
	"github.com/vettid/vettid-relay/internal/secretkey"
)

// The pair-code key from Secrets Manager (RELAY_PAIR_CODE_KEY_SECRET_ARN).

// fakeKeySource stands in for the secret: a key, or the kind of a failed
// read.
type fakeKeySource struct {
	mu    sync.Mutex
	key   []byte
	kind  string
	reads int
}

func (k *fakeKeySource) set(key []byte, kind string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.key, k.kind = slices.Clone(key), kind
}

func (k *fakeKeySource) read(context.Context) (config.Secret, string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.reads++
	if k.key != nil {
		return config.NewSecret(slices.Clone(k.key)), ""
	}
	return config.Secret{}, k.kind
}

func (k *fakeKeySource) count() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.reads
}

const testSecretARN = "arn:aws:secretsmanager:eu-west-1:000000000000:secret:relay-pair-code-key"

var testPairKey2 = bytes.Repeat([]byte{0x6b}, 32)

// keySourceFixture runs a relay that reads its key from src, with a short
// hold and limit 14 out of the way.
func keySourceFixture(t *testing.T, src *fakeKeySource, logs *syncBuf, extra ...Option) *fixture {
	f := newFixtureFull(t, func(c *config.Config) {
		c.PairCodeKeySecretARN = testSecretARN
		c.OpenTokenMaxLifetime = config.PairCodeOpenTokenMin
	}, logs, func(*fixture) []Option {
		return append([]Option{WithPairCodeHold(pcHold), WithPairCodeKeySource(context.Background(), src.read), func(s *Server) {
			s.pc.syncRefunds = true
			s.pc.limiters(func(string, float64, int) ByteLimiter { return ratelimit.New(1000, 100_000, 1000) })
		}}, extra...)
	})
	f.clk.set(pcHour.Add(30 * time.Minute))
	return f
}

// offersCodes reports whether the limits a registration returns offer
// pair codes.
func (f *fixture) offersCodes(p principal) bool {
	f.t.Helper()
	_, m := f.registerAnswer(p)
	l, _ := m["limits"].(map[string]any)
	v, ok := l["pair_codes"]
	return ok && v == true
}

// metric returns the value of the line name in the metrics output.
func (f *fixture) metric(name string) string {
	f.t.Helper()
	var b bytes.Buffer
	f.reg.WriteTo(&b)
	for line := range strings.Lines(b.String()) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), name+" "); ok {
			return v
		}
	}
	return ""
}

// A secret that can't be read leaves the relay running with pair codes
// off; once it reads, codes come on; a later failed read keeps the key; a
// changed key takes over, and claims under the old key id can no longer
// be redeemed. No key is ever logged.
func TestPairCodeKeyFromSource(t *testing.T) {
	src := &fakeKeySource{kind: secretkey.Missing}
	var logs syncBuf
	f := keySourceFixture(t, src, &logs)
	a := newPrincipal(1)
	f.register(a)

	// Off: read once at start; the routes answer as with no key.
	if n := src.count(); n != 1 {
		t.Fatalf("reads at start: %d", n)
	}
	if f.offersCodes(a) {
		t.Fatal("limits offer pair codes without a key")
	}
	f.expectCode(req{method: "GET", path: "/v1/pair-code/salts"}, http.StatusNotFound, CodeNotFound)
	f.expectCode(req{method: "POST", path: "/v1/pair-code/redeem", body: redeemBody()}, http.StatusNotFound, CodeNotFound)
	f.expectCode(req{method: "PUT", path: "/v1/pair-code/" + pcID1, body: putBody("00000000", tagOf(1), "bundle"), signer: &a}, http.StatusNotFound, CodeNotFound)
	f.expectCode(req{method: "DELETE", path: "/v1/pair-code/" + pcID1, signer: &a}, http.StatusNotFound, CodeNotFound)
	want := `"level":"WARN","msg":"pair codes are off: key unreadable","var":"RELAY_PAIR_CODE_KEY_SECRET_ARN","kind":"the secret is missing"}`
	if !strings.Contains(logs.String(), want) {
		t.Fatalf("no warning %s in:\n%s", want, logs.String())
	}
	if u, on := f.metric("relay_pair_code_key_unreadable"), f.metric("relay_pair_codes_on"); u != "1" || on != "0" {
		t.Fatalf("metrics: unreadable %q, on %q", u, on)
	}

	// The next read finds it.
	src.set(testPairKey, "")
	f.s.readPairCodeKey(context.Background())
	if !f.offersCodes(a) {
		t.Fatal("limits offer no pair codes with the key read")
	}
	id1 := paircode.KeyID(testPairKey)
	if !strings.Contains(logs.String(), `"level":"INFO","msg":"pair codes are on","key_id":"`+id1+`"}`) {
		t.Fatalf("no 'on' line:\n%s", logs.String())
	}
	if u, on := f.metric("relay_pair_code_key_unreadable"), f.metric("relay_pair_codes_on"); u != "0" || on != "1" {
		t.Fatalf("metrics: unreadable %q, on %q", u, on)
	}
	salt := f.salts()[0].SaltID
	if code, b := f.do(req{method: "PUT", path: "/v1/pair-code/" + pcID1, body: putBody(salt, tagOf(1), "bundle"), signer: &a}); code != http.StatusCreated {
		t.Fatalf("put: %d %s", code, b)
	}

	// A failed read keeps the key in use.
	src.set(nil, secretkey.Denied)
	f.s.readPairCodeKey(context.Background())
	if !f.offersCodes(a) {
		t.Fatal("a failed read turned pair codes off")
	}
	want = `"level":"WARN","msg":"pair-code key not read again: the key in use stays","var":"RELAY_PAIR_CODE_KEY_SECRET_ARN","kind":"access denied","key_id":"` + id1 + `"}`
	if !strings.Contains(logs.String(), want) {
		t.Fatalf("no warning %s in:\n%s", want, logs.String())
	}
	if u, on := f.metric("relay_pair_code_key_unreadable"), f.metric("relay_pair_codes_on"); u != "1" || on != "1" {
		t.Fatalf("metrics: unreadable %q, on %q", u, on)
	}

	// The same key again changes nothing and says nothing.
	src.set(testPairKey, "")
	before := logs.String()
	f.s.readPairCodeKey(context.Background())
	if after := logs.String(); after != before {
		t.Fatalf("the same key logged: %s", strings.TrimPrefix(after, before))
	}

	// A changed key: the claim under the old key id can't be redeemed; a
	// new one under the new key can.
	src.set(testPairKey2, "")
	f.s.readPairCodeKey(context.Background())
	id2 := paircode.KeyID(testPairKey2)
	want = `"level":"WARN","msg":"pair-code key changed: code claims under the old key id can no longer be redeemed","old_key_id":"` + id1 + `","key_id":"` + id2 + `"}`
	if !strings.Contains(logs.String(), want) {
		t.Fatalf("no warning %s in:\n%s", want, logs.String())
	}
	if code, b, _ := f.redeem(redeemBody(tagEntry(salt, tagOf(1)))); code != http.StatusNotFound || !strings.Contains(string(b), "code_unknown") {
		t.Fatalf("old key's claim: %d %s", code, b)
	}
	if code, b := f.do(req{method: "PUT", path: "/v1/pair-code/" + pcID2, body: putBody(salt, tagOf(2), "bundle2"), signer: &a}); code != http.StatusCreated {
		t.Fatalf("put under the new key: %d %s", code, b)
	}
	if code, b, _ := f.redeem(redeemBody(tagEntry(salt, tagOf(2)))); code != http.StatusOK {
		t.Fatalf("redeem under the new key: %d %s", code, b)
	}

	out := logs.String()
	for name, secret := range map[string]string{
		"k_pc b64": base64.StdEncoding.EncodeToString(testPairKey), "k_pc hex": hex.EncodeToString(testPairKey),
		"k_pc 2 b64": base64.StdEncoding.EncodeToString(testPairKey2), "k_pc 2 hex": hex.EncodeToString(testPairKey2),
		"the ARN": testSecretARN,
	} {
		if strings.Contains(out, secret) {
			t.Errorf("logs contain %s", name)
		}
	}
}

// Every kind of failed read at start leaves codes off with one warning
// naming the variable and the kind; the relay serves.
func TestPairCodeKeyFailedReadKinds(t *testing.T) {
	for _, kind := range []string{secretkey.Missing, secretkey.Denied, secretkey.TimedOut, secretkey.BadKey, secretkey.Other, ""} {
		src := &fakeKeySource{kind: kind}
		var logs syncBuf
		f := keySourceFixture(t, src, &logs)
		a := newPrincipal(1)
		f.register(a)
		if f.offersCodes(a) {
			t.Fatalf("%q: codes on", kind)
		}
		want := kind
		if want == "" {
			want = "no key"
		}
		line := `"level":"WARN","msg":"pair codes are off: key unreadable","var":"RELAY_PAIR_CODE_KEY_SECRET_ARN","kind":"` + want + `"}`
		if n := strings.Count(logs.String(), "pair codes are off"); n != 1 || !strings.Contains(logs.String(), line) {
			t.Fatalf("%q: %d lines, want %s:\n%s", kind, n, line, logs.String())
		}
	}
}

// A key from RELAY_PAIR_CODE_KEY wins over the secret: Load keeps no ARN,
// and the source is never read.
func TestPairCodeKeySourceOnlyWithARN(t *testing.T) {
	src := &fakeKeySource{key: testPairKey2}
	var logs syncBuf
	f := newFixtureFull(t, withPairKey, &logs, func(*fixture) []Option {
		return []Option{WithPairCodeKeySource(context.Background(), src.read)}
	})
	a := newPrincipal(1)
	f.register(a)
	if !f.offersCodes(a) || src.count() != 0 || f.s.pc.current().keyID != paircode.KeyID(testPairKey) {
		t.Fatalf("on %v, reads %d", f.offersCodes(a), src.count())
	}
	if f.metric("relay_pair_codes_on") != "" {
		t.Fatal("source metrics without a source in use")
	}
}

// firstRead calls f before the first read of its body: by then the
// handler runs, and has taken the key it uses.
type firstRead struct {
	io.ReadCloser
	once sync.Once
	f    func()
}

func (b *firstRead) Read(p []byte) (int, error) {
	b.once.Do(b.f)
	return b.ReadCloser.Read(p)
}

// held sends hr with body, and calls during once the handler has started
// reading the body, before the rest of it arrives.
func (f *fixture) held(hr *http.Request, body []byte, during func()) (int, []byte) {
	f.t.Helper()
	reading := make(chan struct{})
	h := f.s.Handler()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = &firstRead{ReadCloser: r.Body, f: func() { close(reading) }}
		h.ServeHTTP(w, r)
	}))
	defer ts.Close()
	u, _ := url.Parse(ts.URL)
	hr.URL.Host = u.Host
	pr, pw := io.Pipe()
	hr.Body, hr.ContentLength = pr, int64(len(body))
	type answer struct {
		code int
		body []byte
		err  error
	}
	got := make(chan answer, 1)
	go func() {
		resp, err := http.DefaultClient.Do(hr)
		if err != nil {
			got <- answer{err: err}
			return
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		got <- answer{code: resp.StatusCode, body: b}
	}()
	pw.Write(body[:1])
	select {
	case <-reading:
	case <-time.After(5 * time.Second):
		f.t.Fatal("the body was never read")
	}
	during()
	pw.Write(body[1:])
	pw.Close()
	a := <-got
	if a.err != nil {
		f.t.Fatal(a.err)
	}
	return a.code, a.body
}

// A request keeps the key it started with: the key id and the MACs of one
// request come from one key, even when the key changes while it runs.
func TestPairCodeKeyHeldRequestKeepsItsKey(t *testing.T) {
	f := pairCodeFixture(t, nil)
	a := newPrincipal(1)
	f.register(a)
	salt := f.salts()[0].SaltID
	oldKey := f.s.pc.current().key
	swap := func(k []byte) func() { return func() { f.s.pc.setKey(k) } }

	// A put held while the key changes files its claim under the old key:
	// an ordinary redeem under the old key finds it.
	put := putBody(salt, tagOf(1), "bundle")
	if code, b := f.held(f.build(req{method: "PUT", path: "/v1/pair-code/" + pcID1, body: put, signer: &a}), put, swap(testPairKey2)); code/100 != 2 {
		t.Fatalf("held put: %d %s", code, b)
	}
	f.s.pc.setKey(oldKey)
	if code, b, _ := f.redeem(redeemBody(tagEntry(salt, tagOf(1)))); code != http.StatusOK {
		t.Fatalf("redeem after a held put: %d %s", code, b)
	}

	// A claim filed under the old key by an ordinary put: a redeem held
	// while the key changes still finds it, with the old key it started with.
	if code, b := f.do(req{method: "PUT", path: "/v1/pair-code/" + pcID2, body: putBody(salt, tagOf(2), "bundle2"), signer: &a}); code/100 != 2 {
		t.Fatalf("put: %d %s", code, b)
	}
	rd := redeemBody(tagEntry(salt, tagOf(2)))
	if code, b := f.held(f.build(req{method: "POST", path: "/v1/pair-code/redeem", body: rd}), rd, swap(testPairKey2)); code != http.StatusOK {
		t.Fatalf("held redeem: %d %s", code, b)
	}
}

// The key is read again on its own, every 5 minutes in production; codes
// come on by themselves once the secret reads.
func TestPairCodeKeyReread(t *testing.T) {
	if config.PairCodeKeyReread != 5*time.Minute || config.PairCodeKeyReadTimeout != 5*time.Second {
		t.Fatalf("reread %v, timeout %v", config.PairCodeKeyReread, config.PairCodeKeyReadTimeout)
	}
	src := &fakeKeySource{kind: secretkey.Missing}
	plain := keySourceFixture(t, src, &syncBuf{})
	if plain.s.pcSrc.every != config.PairCodeKeyReread {
		t.Fatalf("reread every %v", plain.s.pcSrc.every)
	}

	src = &fakeKeySource{kind: secretkey.Missing}
	f := keySourceFixture(t, src, &syncBuf{}, WithPairCodeKeyReread(20*time.Millisecond))
	a := newPrincipal(1)
	f.register(a)
	src.set(testPairKey, "")
	deadline := time.Now().Add(5 * time.Second)
	for !f.offersCodes(a) {
		if time.Now().After(deadline) {
			t.Fatalf("codes still off after %d reads", src.count())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if src.count() < 2 {
		t.Fatalf("reads: %d", src.count())
	}
}

// A read in progress when the relay stops ends with it: Close doesn't
// wait for the read, and the cut-short read says nothing.
func TestPairCodeKeyReadAtShutdown(t *testing.T) {
	blocked := make(chan struct{}, 1)
	var calls atomic.Int64
	read := func(ctx context.Context) (config.Secret, string) {
		if calls.Add(1) == 1 {
			return config.Secret{}, secretkey.Missing
		}
		select {
		case blocked <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return config.Secret{}, secretkey.TimedOut
	}
	var logs syncBuf
	f := newFixtureFull(t, func(c *config.Config) {
		c.PairCodeKeySecretARN = testSecretARN
		c.OpenTokenMaxLifetime = config.PairCodeOpenTokenMin
	}, &logs, func(*fixture) []Option {
		return []Option{WithPairCodeKeySource(context.Background(), read), WithPairCodeKeyReread(10 * time.Millisecond)}
	})
	select {
	case <-blocked:
	case <-time.After(5 * time.Second):
		t.Fatal("no second read")
	}
	before := strings.Count(logs.String(), "key unreadable")
	done := make(chan struct{})
	go func() { f.s.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Close waits for the read")
	}
	if after := strings.Count(logs.String(), "key unreadable"); after != before || strings.Contains(logs.String(), secretkey.TimedOut) {
		t.Fatalf("the cut-short read logged:\n%s", logs.String())
	}
}

// The first read runs under the start's context: a stop at start cuts it
// short, and it says nothing.
func TestPairCodeKeyFirstReadUnderStart(t *testing.T) {
	start, cancel := context.WithCancel(context.Background())
	cancel()
	var got context.Context
	read := func(ctx context.Context) (config.Secret, string) {
		got = ctx
		return config.Secret{}, secretkey.Other
	}
	var logs syncBuf
	newFixtureFull(t, func(c *config.Config) {
		c.PairCodeKeySecretARN = testSecretARN
		c.OpenTokenMaxLifetime = config.PairCodeOpenTokenMin
	}, &logs, func(*fixture) []Option { return []Option{WithPairCodeKeySource(start, read)} })
	if got == nil || got.Err() == nil {
		t.Fatal("the first read didn't run under the start's context")
	}
	if strings.Contains(logs.String(), "key unreadable") {
		t.Fatalf("a read cut short at start logged:\n%s", logs.String())
	}
}
