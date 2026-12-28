package secretkey

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"
	"github.com/aws/smithy-go"
)

// fakeGetter answers GetSecretValue with out or err, or waits for the
// context's end if block.
type fakeGetter struct {
	out   *secretsmanager.GetSecretValueOutput
	err   error
	block bool
	got   string // the SecretId asked for
}

func (g *fakeGetter) GetSecretValue(ctx context.Context, in *secretsmanager.GetSecretValueInput, _ ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error) {
	g.got = aws.ToString(in.SecretId)
	if g.block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return g.out, g.err
}

const arn = "arn:aws:secretsmanager:eu-west-1:000000000000:secret:relay-pair-code-key"

var key = bytes.Repeat([]byte{0x5a}, 32)

func text(s string) *secretsmanager.GetSecretValueOutput {
	return &secretsmanager.GetSecretValueOutput{SecretString: aws.String(s)}
}

func TestRead(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString(key)
	for _, c := range []struct {
		name string
		g    *fakeGetter
		kind string
	}{
		{"the key", &fakeGetter{out: text(b64)}, ""},
		{"the key with a newline", &fakeGetter{out: text(b64 + "\n")}, ""},
		{"missing", &fakeGetter{err: &types.ResourceNotFoundException{Message: aws.String("Secrets Manager can't find the specified secret.")}}, Missing},
		{"missing, as a generic error", &fakeGetter{err: &smithy.GenericAPIError{Code: "ResourceNotFoundException"}}, Missing},
		{"access denied", &fakeGetter{err: &smithy.GenericAPIError{Code: "AccessDeniedException", Message: "not authorized to perform secretsmanager:GetSecretValue on " + arn}}, Denied},
		{"a timeout", &fakeGetter{block: true}, TimedOut},
		{"a KMS key that can't be used", &fakeGetter{err: &types.DecryptionFailure{Message: aws.String("no access to the KMS key")}}, Other},
		{"another failure", &fakeGetter{err: errors.New("dial tcp: connection refused")}, Other},
		{"too short", &fakeGetter{out: text(base64.StdEncoding.EncodeToString(key[:31]))}, BadKey},
		{"too long", &fakeGetter{out: text(base64.StdEncoding.EncodeToString(append(key, 0)))}, BadKey},
		{"not base64", &fakeGetter{out: text("not a key at all!")}, BadKey},
		{"binary only", &fakeGetter{out: &secretsmanager.GetSecretValueOutput{SecretBinary: key}}, BadKey},
		{"no answer", &fakeGetter{}, BadKey},
	} {
		start := time.Now()
		k, kind := Read(context.Background(), c.g, arn, 50*time.Millisecond)
		if kind != c.kind || (kind == "") != bytes.Equal(k.Bytes(), key) {
			t.Errorf("%s: kind %q, key %v", c.name, kind, k.Bytes() != nil)
		}
		if kind != "" && k.Bytes() != nil {
			t.Errorf("%s: a key with a failure", c.name)
		}
		if c.g.got != arn {
			t.Errorf("%s: asked for %q", c.name, c.g.got)
		}
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("%s: took %v", c.name, d)
		}
	}
}

// The kinds name the failure only: none carries the ARN or a value.
func TestKindsCarryNothing(t *testing.T) {
	for _, k := range []string{Missing, Denied, TimedOut, BadKey, Other} {
		if bytes.Contains([]byte(k), []byte("arn:")) || bytes.Contains([]byte(k), []byte(base64.StdEncoding.EncodeToString(key))) {
			t.Errorf("kind %q", k)
		}
	}
}
