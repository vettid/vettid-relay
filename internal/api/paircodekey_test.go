package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"slices"
	"strings"
	"sync"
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
func keySourceFixture(t *testing.T, src *fakeKeySource, logs *syncBuf) *fixture {
	f := newFixtureFull(t, func(c *config.Config) {
		c.PairCodeKeySecretARN = testSecretARN
		c.OpenTokenMaxLifetime = config.PairCodeOpenTokenMin
	}, logs, func(*fixture) []Option {
		return []Option{WithPairCodeHold(pcHold), WithPairCodeKeySource(src.read), func(s *Server) {
			s.pc.syncRefunds = true
			s.pc.limiters(func(string, float64, int) ByteLimiter { return ratelimit.New(1000, 100_000, 1000) })
		}}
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
		return []Option{WithPairCodeKeySource(src.read)}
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
