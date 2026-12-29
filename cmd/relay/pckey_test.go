package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"

	"github.com/vettid/vettid-relay/internal/config"
	"github.com/vettid/vettid-relay/internal/secretkey"
)

// keyGetter answers every GetSecretValue with the test key.
type keyGetter struct{ asked atomic.Value }

func (g *keyGetter) GetSecretValue(_ context.Context, in *secretsmanager.GetSecretValueInput, _ ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error) {
	g.asked.Store(aws.ToString(in.SecretId))
	return &secretsmanager.GetSecretValueOutput{SecretString: aws.String(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x5a}, 32)))}, nil
}

type startKey struct{}

// run reads the secret of RELAY_PAIR_CODE_KEY_SECRET_ARN before it is
// ready, under its own context and the 5 s limit: the relay is ready with
// pair codes on.
func TestRunReadsPairCodeKeySecret(t *testing.T) {
	const arn = "arn:aws:secretsmanager:eu-west-1:000000000000:secret:relay-pair-code-key"
	g := &keyGetter{}
	var first atomic.Pointer[context.Context]
	var firstAt time.Time
	prev := loadSecrets
	loadSecrets = func(ctx context.Context) (secretkey.Getter, error) {
		if first.CompareAndSwap(nil, &ctx) {
			firstAt = time.Now()
		}
		return g, nil
	}
	t.Cleanup(func() { loadSecrets = prev })

	cfg := config.Defaults()
	cfg.ListenAddr = freeAddr(t)
	cfg.MetricsAddr = freeAddr(t)
	cfg.BaseURL = "https://relay.example"
	cfg.DBPath = filepath.Join(t.TempDir(), "relay.db")
	cfg.ShutdownTimeout = 5 * time.Second
	cfg.OpenTokenMaxLifetime = config.PairCodeOpenTokenMin
	cfg.PairCodeKeySecretARN = arn

	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), startKey{}, "start"))
	defer cancel()
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- run(ctx, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), ready) }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("run exited early: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("relay not ready")
	}
	if a, _ := g.asked.Load().(string); a != arn {
		t.Fatalf("asked for %q", a)
	}
	// The first read: under run's context (a stop at start reaches it), and
	// within config.PairCodeKeyReadTimeout.
	fc := *first.Load()
	if fc.Value(startKey{}) != "start" {
		t.Fatal("the first read isn't under run's context")
	}
	if dl, ok := fc.Deadline(); !ok || dl.Sub(firstAt) > config.PairCodeKeyReadTimeout || dl.Sub(firstAt) < config.PairCodeKeyReadTimeout-time.Second {
		t.Fatalf("the first read's deadline is %v away, want %v", dl.Sub(firstAt), config.PairCodeKeyReadTimeout)
	}
	resp, err := http.Get("http://" + cfg.MetricsAddr + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(b), "\nrelay_pair_codes_on 1\n") || !strings.Contains(string(b), "\nrelay_pair_code_key_unreadable 0\n") {
		t.Fatalf("metrics:\n%s", b)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// A credentials endpoint that hangs: each read fails within its deadline,
// and the credentials request it started is closed too, not left open.
// No request leaves this machine: both endpoints are local test servers.
func TestSecretsLoaderClosesHungCredentialRequests(t *testing.T) {
	var open atomic.Int64
	stop := make(chan struct{})
	creds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		open.Add(1)
		defer open.Add(-1)
		select { // hangs until the client gives up (or the test ends)
		case <-r.Context().Done():
		case <-stop:
		}
	}))
	defer creds.Close()
	defer close(stop)
	sm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("Secrets Manager asked without credentials")
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer sm.Close()
	none := filepath.Join(t.TempDir(), "none")
	for k, v := range map[string]string{
		"AWS_CONTAINER_CREDENTIALS_FULL_URI":     creds.URL,
		"AWS_ENDPOINT_URL_SECRETS_MANAGER":       sm.URL,
		"AWS_REGION":                             "eu-west-1",
		"AWS_CONFIG_FILE":                        none,
		"AWS_SHARED_CREDENTIALS_FILE":            none,
		"AWS_EC2_METADATA_DISABLED":              "true",
		"AWS_ACCESS_KEY_ID":                      "",
		"AWS_SECRET_ACCESS_KEY":                  "",
		"AWS_SESSION_TOKEN":                      "",
		"AWS_PROFILE":                            "",
		"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "",
		"AWS_CONTAINER_AUTHORIZATION_TOKEN":      "",
		"AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE": "",
		"AWS_WEB_IDENTITY_TOKEN_FILE":            "",
		"AWS_ROLE_ARN":                           "",
	} {
		t.Setenv(k, v)
	}
	read := secretkey.Source("arn:aws:secretsmanager:eu-west-1:000000000000:secret:relay-pair-code-key",
		secretsLoader(300*time.Millisecond), 200*time.Millisecond)
	for i := range 5 {
		if _, kind := read(context.Background()); kind == "" {
			t.Fatalf("read %d succeeded", i+1)
		}
	}
	deadline := time.Now().Add(3 * time.Second)
	for open.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := open.Load(); n != 0 {
		t.Fatalf("%d credentials requests still open", n)
	}
}
