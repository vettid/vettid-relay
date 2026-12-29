package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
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

// run reads the secret of RELAY_PAIR_CODE_KEY_SECRET_ARN before it is
// ready: the relay is ready with pair codes on.
func TestRunReadsPairCodeKeySecret(t *testing.T) {
	const arn = "arn:aws:secretsmanager:eu-west-1:000000000000:secret:relay-pair-code-key"
	g := &keyGetter{}
	prev := loadSecrets
	loadSecrets = func(context.Context) (secretkey.Getter, error) { return g, nil }
	t.Cleanup(func() { loadSecrets = prev })

	cfg := config.Defaults()
	cfg.ListenAddr = freeAddr(t)
	cfg.MetricsAddr = freeAddr(t)
	cfg.BaseURL = "https://relay.example"
	cfg.DBPath = filepath.Join(t.TempDir(), "relay.db")
	cfg.ShutdownTimeout = 5 * time.Second
	cfg.OpenTokenMaxLifetime = config.PairCodeOpenTokenMin
	cfg.PairCodeKeySecretARN = arn

	ctx, cancel := context.WithCancel(context.Background())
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
