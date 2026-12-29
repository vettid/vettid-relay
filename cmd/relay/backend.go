package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/endpointcreds"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"

	"github.com/vettid/vettid-relay/internal/api"
	"github.com/vettid/vettid-relay/internal/config"
	"github.com/vettid/vettid-relay/internal/coord"
	"github.com/vettid/vettid-relay/internal/metrics"
	"github.com/vettid/vettid-relay/internal/secretkey"
	"github.com/vettid/vettid-relay/internal/store"
	"github.com/vettid/vettid-relay/internal/store/dynamo"
)

// openStore opens the configured backend. SQLite creates the database file
// in WAL mode before the relay listens; DynamoDB is checked with one read.
// It then raises the store's high-water mark of the advertised token
// lifetimes to the current limits, sets cfg.RetentionLifetime to the mark,
// and the store's tombstone policy from it (§6.10).
func openStore(ctx context.Context, cfg *config.Config, log *slog.Logger) (store.Backend, error) {
	st, err := openBackend(ctx, *cfg)
	if err != nil {
		return nil, err
	}
	if err := applyLifetimeMark(ctx, st, cfg, log); err != nil {
		st.Close()
		return nil, err
	}
	return st, nil
}

// applyLifetimeMark raises st's lifetime mark to cfg's limits, sets
// cfg.RetentionLifetime to it and st's tombstone policy from it. A store
// without a mark, or a failing one, is an error: the relay doesn't start.
func applyLifetimeMark(ctx context.Context, st store.Backend, cfg *config.Config, log *slog.Logger) error {
	m, ok := st.(store.LifetimeMarker)
	if !ok {
		return fmt.Errorf("store %s keeps no lifetime mark", cfg.Store)
	}
	_, before := m.LifetimeMark(ctx)
	mark, err := m.RaiseLifetimeMark(ctx, max(cfg.MaxTokenLifetime, cfg.OpenTokenMaxLifetime))
	if err != nil {
		return fmt.Errorf("lifetime mark: %w", err)
	}
	// An invalid mark smaller than the limits (negative, a fraction) is
	// replaced by the raise: it leaves a trace, with the value it had.
	if errors.Is(before, store.ErrMarkInvalid) && log != nil {
		log.WarnContext(lifecycle, "stored lifetime mark was invalid; this start replaced it with its limits",
			"stored", before.Error(), "mark", mark.String())
	}
	cfg.RetentionLifetime = mark
	m.SetTombstones(api.TombstonePolicy(*cfg))
	return nil
}

func openBackend(ctx context.Context, cfg config.Config) (store.Backend, error) {
	if cfg.Store != "dynamodb" {
		return store.Open(ctx, cfg.DBPath, store.WithTombstones(api.TombstonePolicy(cfg)))
	}
	awsCfg, err := awsconfig.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("aws config: %w", err)
	}
	db := dynamodb.NewFromConfig(awsCfg, func(o *dynamodb.Options) {
		if cfg.DynamoEndpoint != "" {
			o.BaseEndpoint = aws.String(cfg.DynamoEndpoint)
		}
	})
	var objects dynamo.Objects
	if cfg.BlobsEnabled {
		objects = s3.NewFromConfig(awsCfg, func(o *s3.Options) {
			if cfg.S3Endpoint != "" {
				o.BaseEndpoint = aws.String(cfg.S3Endpoint)
				o.UsePathStyle = true
				o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
				o.ResponseChecksumValidation = aws.ResponseChecksumValidationWhenRequired
			}
		})
	}
	st, err := dynamo.New(dynamo.Config{
		Table: cfg.DynamoTable, Bucket: cfg.BlobBucket, DB: db, S3: objects,
		// A rotated-away mailbox must stop resolving when its grace ends.
		MailboxCacheTTL: min(5*time.Minute, cfg.RotationGrace/2),
		Tombstones:      api.TombstonePolicy(cfg),
	})
	if err != nil {
		return nil, err
	}
	if err := st.Ping(ctx); err != nil {
		return nil, fmt.Errorf("dynamodb table %s: %w", cfg.DynamoTable, err)
	}
	return st, nil
}

// openCoord connects to Valkey (IAM-authenticated on ElastiCache).
func openCoord(ctx context.Context, cfg config.Config, reg *metrics.Registry) (*coord.Client, error) {
	cc := coord.Config{Addr: cfg.ValkeyAddr, TLS: cfg.ValkeyTLS, Prefix: cfg.ValkeyPrefix}
	if cfg.ValkeyIAMUser != "" {
		awsCfg, err := awsconfig.LoadDefaultConfig(ctx)
		if err != nil {
			return nil, fmt.Errorf("aws config: %w", err)
		}
		cc.IAMUser, cc.CacheName, cc.Serverless = cfg.ValkeyIAMUser, cfg.ValkeyCacheName, cfg.ValkeyServerless
		cc.Region, cc.Credentials = awsCfg.Region, awsCfg.Credentials
	}
	return coord.Open(ctx, cc, reg)
}

// loadSecrets builds the Secrets Manager client for one read of the
// pair-code key, with the task's own AWS credentials (tests replace it).
var loadSecrets = secretsLoader(config.PairCodeKeyReadTimeout)

// secretsLoader is loadSecrets with timeout as the total timeout of the
// credentials endpoint's own HTTP client (the ECS task role's). The read's
// deadline ends the read, but a credentials request it started would stay
// open as long as the endpoint hangs.
func secretsLoader(timeout time.Duration) secretkey.Loader {
	return func(ctx context.Context) (secretkey.Getter, error) {
		creds := awshttp.NewBuildableClient().WithTimeout(timeout)
		awsCfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithEndpointCredentialOptions(func(o *endpointcreds.Options) {
			o.HTTPClient = creds
		}))
		if err != nil {
			return nil, err
		}
		return secretsmanager.NewFromConfig(awsCfg), nil
	}
}
