// Package secretkey reads the pair-code key k_pc (RELAY-PROTOCOL §6.9.1)
// from a Secrets Manager secret (RELAY_PAIR_CODE_KEY_SECRET_ARN), so that
// a secret that is missing or can't be read turns pair codes off instead
// of keeping the relay from starting.
//
// A failed read is reported by its kind only: never the value, and never
// the error's text, which can carry the request's details.
package secretkey

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"
	"github.com/aws/smithy-go"

	"github.com/vettid/vettid-relay/internal/config"
)

// The kinds of failed read.
const (
	Missing  = "the secret is missing"
	Denied   = "access denied"
	TimedOut = "timed out"
	BadKey   = "not a base64 key of 32 bytes"
	Other    = "the secret can't be read"
	NoConfig = "the AWS configuration can't be loaded"
)

// Getter is the one Secrets Manager call the relay makes.
type Getter interface {
	GetSecretValue(ctx context.Context, in *secretsmanager.GetSecretValueInput, opts ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error)
}

// Loader builds a client: the AWS configuration and its credentials, and
// a Secrets Manager client on them.
type Loader func(ctx context.Context) (Getter, error)

// Source returns the relay's read of the secret arn: each read within
// timeout, the client's building included. A client is built for each
// read until one succeeds, and again after any read that fails, so that a
// configuration or a credentials request that failed or hung once fails
// no later read.
func Source(arn string, load Loader, timeout time.Duration) func(ctx context.Context) (config.Secret, string) {
	var mu sync.Mutex
	var kept Getter // the client of the last read, if it succeeded
	return func(ctx context.Context) (config.Secret, string) {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		mu.Lock()
		g := kept
		kept = nil
		mu.Unlock()
		if g == nil {
			var err error
			if g, err = load(ctx); err != nil || g == nil {
				if errors.Is(ctx.Err(), context.DeadlineExceeded) {
					return config.Secret{}, TimedOut
				}
				return config.Secret{}, NoConfig
			}
		}
		k, kind := Read(ctx, g, arn, timeout)
		if kind == "" {
			mu.Lock()
			kept = g
			mu.Unlock()
		}
		return k, kind
	}
}

// Read reads k_pc from the secret arn, within timeout: its current
// version's text, base64 of exactly 32 bytes (as for
// RELAY_PAIR_CODE_KEY). It returns the key, or no key and the kind of
// failure.
func Read(ctx context.Context, g Getter, arn string, timeout time.Duration) (config.Secret, string) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := g.GetSecretValue(ctx, &secretsmanager.GetSecretValueInput{SecretId: aws.String(arn)})
	if err != nil {
		return config.Secret{}, kind(ctx, err)
	}
	if out == nil || out.SecretString == nil {
		return config.Secret{}, BadKey // a binary secret, or none
	}
	k, ok := config.ParsePairCodeKey(*out.SecretString)
	if !ok {
		return config.Secret{}, BadKey
	}
	return k, ""
}

// kind names the failure of a read whose context was ctx.
func kind(ctx context.Context, err error) string {
	var nf *types.ResourceNotFoundException
	if errors.As(err, &nf) {
		return Missing
	}
	var ae smithy.APIError
	if errors.As(err, &ae) {
		switch ae.ErrorCode() {
		case "ResourceNotFoundException":
			return Missing
		case "AccessDeniedException":
			return Denied
		}
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return TimedOut
	}
	return Other
}
