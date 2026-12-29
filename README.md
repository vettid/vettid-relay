# vettid-relay

A small, vendor-neutral mailbox relay for VettID. It stores **opaque,
end-to-end-encrypted payloads** for recipients who alone decide who may
deposit, and moves them between vaults, apps and agents. The relay holds no
keys to payload content: a compromised relay can drop or delay messages, but
can't read or forge them.

- **Protocol:** [`docs/RELAY-PROTOCOL.md`](docs/RELAY-PROTOCOL.md)
  (**v0.14.1**, reported by `relay -version` and `/healthz`). This repository
  implements all of it:
  - registration
  - deposit tokens (PASETO v4.public, sender-bound), plus one-shot open
    tokens for first contact (§5.6)
  - deposit, and long-poll and WebSocket collect with the depositor's
    `sender` key
  - ack, denylist revocation and key rotation
  - owner-signed mailbox deletion with re-registration tombstones (§6.10)
  - the optional blob transfer (§6.8)
  - single-fetch claims for bootstrap bundles (§6.9)
  - code claims, found by a short pairing code the relay never receives
    (§6.9.1), when it holds a pair-code key

  Every test vector in §9 is reproduced byte-for-byte in the tests.
- **Client guide:** [`docs/CLIENT-NOTES.md`](docs/CLIENT-NOTES.md).
- **Stack:** Go standard library `net/http`, pure-Go SQLite
  (`modernc.org/sqlite`, WAL), `github.com/coder/websocket`,
  `github.com/oklog/ulid/v2`. PASETO v4.public and the Prometheus exporter
  are implemented in-tree on `crypto/ed25519` and the standard library.
  There is no CGO, and the binary is static.
- **Two stores, one protocol.** `RELAY_STORE=sqlite` (default): one file,
  one process. `RELAY_STORE=dynamodb`: DynamoDB + S3 + Valkey, shared by any
  number of relay processes behind one URL (rolling deploys without
  downtime, autoscaling). Clients can't tell them apart; both pass the same
  conformance suite and the whole API test suite. For the shared store this
  adds the AWS SDK for Go v2 (DynamoDB, S3) and `valkey-go`.

## Quick start

```sh
make build                                   # bin/relay, bin/relayctl
RELAY_BASE_URL=http://localhost:8080 RELAY_DB_PATH=./relay.db ./bin/relay
./bin/relayctl -url http://localhost:8080 smoke   # end-to-end check
```

`relayctl smoke` registers two throwaway principals, then runs the main flow:
it mints a token, deposits a message, collects it by long-poll (and reports
the wake latency), and acks it. It then uploads, fetches and deletes a 1 MiB
blob. Next it runs first contact: it leaves a claim, a stranger fetches it
exactly once, the stranger deposits once with a one-shot open token, and
the collect shows the stranger as `sender`. It revokes the sender and
checks that the next deposit is rejected. Finally (relay ≥ 0.5.0) it
deletes the owner's mailbox while a long-poll is parked on it, checks that
the long-poll ends with `mailbox_unknown` and a fresh token's deposit is
refused, and deletes the sender's mailbox too, so a smoke run against a live
relay leaves only the stranger's unregistered key behind. Against an older
relay the deletion steps are skipped.

Other `relayctl` commands run each step by hand: `keygen`, `register`,
`mint`, `mint-open`, `deposit`, `collect`, `revoke`, `blob-put`,
`blob-get`, `claim-put`, `claim-get` and `delete-mailbox` (which takes
`-confirm <mailbox id>` as a guard). Run `relayctl` with no arguments
for usage.

## Container

```sh
docker build --build-arg VERSION=$(git rev-parse --short HEAD) -t vettid-relay .
docker buildx build --platform linux/amd64,linux/arm64 -t vettid-relay .
docker run -p 8080:8080 -v relay-data:/data -e RELAY_BASE_URL=https://relay.example.org vettid-relay
```

- Distroless `static-debian13:nonroot` base, pinned by digest. The image is
  about 15 MB and runs as uid/gid 65532.
- The binary path is stable: **`/relay`**.
- **Health check command:** `/relay -healthcheck`. It GETs
  `http://127.0.0.1:<port of RELAY_LISTEN_ADDR>/healthz` with a 3 s timeout
  and exits 0 on HTTP 200, 1 otherwise. It needs no shell or curl. Use it
  as the container platform's health check, for example ECS
  `["CMD", "/relay", "-healthcheck"]`.
- State lives in `/data/relay.db` (and its `-wal`/`-shm` files). Mount
  persistent storage at `/data`.
- The database file is created in WAL mode **before** the listeners start,
  so it exists by the time `/healthz` first returns 200. A replication
  sidecar such as Litestream can wait on the relay's health.

## Configuration

All configuration is through environment variables. The relay holds no
secrets, so none of these are sensitive. Durations accept Go syntax (`90s`,
`336h`) or a bare integer number of seconds, at most 9223372036 (about
292 years, what a Go duration holds); a larger integer is refused at
start, not wrapped.

| Variable | Default | Meaning |
|---|---|---|
| `RELAY_LISTEN_ADDR` | `:8080` | Public HTTP listen address. |
| `RELAY_BASE_URL` | `http://localhost:8080` | Public base URL of this relay, for example `https://relay.vettid.org`. Deposit-token `aud` must equal it **exactly**, so leave off any trailing slash. |
| `RELAY_STORE` | `sqlite` | `sqlite` (one process) or `dynamodb` (several processes on a shared store; see [Multi-process hosting](#multi-process-hosting)). |
| `RELAY_DB_PATH` | `relay.db` | SQLite database file (`/data/relay.db` in the image). `sqlite` only. |
| `RELAY_DYNAMODB_TABLE` | | DynamoDB table (`dynamodb`, required). Layout: `internal/store/dynamo`. |
| `RELAY_BLOB_BUCKET` | | S3 bucket for blob bodies (`dynamodb` with blobs enabled, required). |
| `RELAY_VALKEY_ADDR` | | Valkey `host:port` for the shared replay cache, rate limits and wake-on-deposit (`dynamodb`, required). |
| `RELAY_VALKEY_TLS` | `false` | TLS to Valkey (ElastiCache Serverless requires it). |
| `RELAY_VALKEY_IAM_USER` / `RELAY_VALKEY_CACHE_NAME` | | ElastiCache IAM authentication: user id and cache name for the SigV4 token (needs TLS; no password anywhere). |
| `RELAY_VALKEY_SERVERLESS` | `true` | The IAM token targets a serverless cache (`false` for a replication group). |
| `RELAY_VALKEY_PREFIX` | `relay` | Key and channel namespace. Processes serving one relay URL must share it. |
| `RELAY_EMPTY_HINTS` | `true` | With Valkey: collectors skip the store query for mailboxes known to be empty (see below). |
| `RELAY_EMPTY_SKIP_MAX` | `5m` | Longest time one "mailbox is empty" finding is trusted: the worst-case delivery delay if a deposit's hint update is lost. |
| `RELAY_DYNAMODB_ENDPOINT` / `RELAY_S3_ENDPOINT` | | Development and tests only (DynamoDB Local, a fake S3). AWS credentials and region come from the standard SDK chain (`AWS_REGION`, the ECS task role). |
| `RELAY_TRUST_PROXY` | `false` | `true` means the client IP is the **last** `X-Forwarded-For` hop, which is the one the load balancer (AWS ALB) appends. Earlier hops are client-controlled and ignored. Enable this only behind a proxy that always appends. |
| `RELAY_METRICS_ADDR` | `127.0.0.1:9090` | Prometheus `/metrics` listener. It must differ from the public address; an empty value disables it. Never expose it publicly. |
| `RELAY_LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error`. |
| `RELAY_LOG_INFO_RPS` / `RELAY_LOG_INFO_BURST` | `100` / `1000` | Log budget per relay process: info lines beyond it are dropped and counted (`log_dropped` in the `rate limits` line, `relay_log_lines_dropped_total`). The access lines of successful requests that change a mailbox's state (register, rotate, denylist, delete mailbox) have a second budget of the same size that other lines can't use up. Never dropped: the `rate limits` line (production alarms when it goes missing) and the process's start, drain and stop lines. Warn and error lines are not budgeted, but one message with the same `err`, `route` and `panic` values is written at most once per 10 s; the next one carries `repeated` (`log_suppressed`, `relay_log_lines_suppressed_total`). |
| `RELAY_MAX_PAYLOAD_BYTES` | `262144` | Max decoded deposit payload (`max_payload_bytes`). |
| `RELAY_MESSAGE_TTL` | `336h` (14 d) | Lifetime of an unacked message (`message_ttl_seconds`). At least 1 s (it is advertised in whole seconds), and at most 14 days while `RELAY_SERVES_VAULTS` is true (RELAY-PROTOCOL §6.1); a larger value is refused at start. An expired message is never delivered, but with the DynamoDB store its item stays stored until DynamoDB's TTL deletes it, typically within a few days of expiry. |
| `RELAY_VISIBILITY_TIMEOUT` | `60s` | Lease length for collected, unacked messages (`visibility_timeout_seconds`); whole seconds, at least 1. |
| `RELAY_BLOBS_ENABLED` | `true` | Serve `/v1/blob` (§6.8) and advertise blob limits at registration. |
| `RELAY_MAX_BLOB_BYTES` | `8388608` | Max blob size (`max_blob_bytes`). An upload must declare its length (`Content-Length`, else `400 bad_request`); a declared length over this is refused unread (`413`). |
| `RELAY_BLOB_TTL` | `168h` (7 d) | Blob lifetime (`blob_ttl_seconds`). |
| `RELAY_MAX_CONCURRENT_BLOB_TRANSFERS` | `8` | Concurrent blob uploads plus downloads, per relay process. An upload streams to the store and holds a buffer (tens of KiB); a download from S3 streams too, one from the SQLite store holds its blob (up to `max_blob_bytes`). Uploads may use all but `RELAY_MAX_BLOB_TRANSFERS_PER_MAILBOX` of them (6 by default): the rest are kept for downloads. An upload takes its slot only once its body has begun to arrive. Beyond it, `429 rate_limited` with `retry_after` 2. |
| `RELAY_MAX_BLOB_TRANSFERS_PER_MAILBOX` | `2` | Uploads to one mailbox, and separately downloads by its owner, at a time per process; besides, one sender key has at most one upload to a mailbox at a time. Senders therefore can't keep an owner from its blobs. At least 1 and less than `RELAY_MAX_CONCURRENT_BLOB_TRANSFERS`. Beyond it, `429 rate_limited` with `retry_after` 2. |
| `RELAY_BLOB_EVICT_MIN_AGE` | `30s` | When a new upload finds no upload slot free (in the process, or in its mailbox), one upload is cut off and the new one takes its slot. It must be *evictable*: older than 5 s (one pace window), from another network than the newcomer's (IPv4 address or IPv6 /48), and older than this or from a network that has held upload slots for this long (gaps under this long with no slot don't reset the clock). Of those, the one with the fewest bytes received over the last 10 s goes; of nearly equal speeds, the one from the network holding the most slots. It is answered `429 rate_limited` with `retry_after` 2 and the connection closed, and its sent bytes stay charged. If none is evictable, the new upload is refused as before. Counted as `blob_evicted`. |
| `RELAY_BLOB_PACE_BYTES` | `16384` | A blob body, up or down, must move at least this many bytes in every 5 s, or the transfer is dropped (an upload is answered `400` with the connection closed) and its slot freed. No transfer takes longer than 5 minutes (an 8 MiB blob needs 28 KiB/s). |
| `RELAY_MAILBOX_MAX_MESSAGES` | `10000` | Per-mailbox cap on stored messages (`quota_exceeded`). |
| `RELAY_MAILBOX_MAX_BYTES` | `33554432` (32 MiB) | Per-mailbox cap on stored payload bytes (`quota_exceeded`); `0` means no cap. At least `RELAY_MAX_PAYLOAD_BYTES`. A mailbox that already holds more (the default was 128 MiB) keeps its messages and is collected as before; deposits to it are refused until acks or expiry bring it under the cap. |
| `RELAY_MAILBOX_MAX_BLOB_BYTES` | `67108864` | Per-mailbox storage cap (`max_mailbox_blob_bytes`, §6.8, §6.9). It counts blobs deposited to the mailbox plus claims the mailbox created. `RELAY_MAX_BLOB_BYTES` of it is kept for uploads under the owner's device tokens (`owner_device`, §5.2): any other upload is refused (`quota_exceeded`, `quota: "mailbox_blobs"`) when it would leave less free; device-token uploads and the owner's claims may use the whole cap. With blobs enabled, at least 2 × `RELAY_MAX_BLOB_BYTES`. |
| `RELAY_MAX_SENDER_BLOB_BYTES` | `0` (2 × `RELAY_MAX_BLOB_BYTES`, 16 MiB) | One sender key's share of a mailbox's blob storage (`max_sender_blob_bytes`, §6.8): between `RELAY_MAX_BLOB_BYTES` and twice it. Over it, `quota_exceeded` with `quota: "sender_blobs"`. |
| `RELAY_MAX_SENDER_BLOBS` | `16` | How many blobs one sender key may hold in one mailbox (`max_sender_blobs`), so that tiny blobs can't fill the mailbox's list. Over it, `quota_exceeded` with `quota: "sender_blobs"`. |
| `RELAY_MAILBOX_MAX_DENYLIST` | `10000` | Per-mailbox cap on live denylist entries. |
| `RELAY_ROTATION_GRACE` | `336h` (14 d) | How long a rotated-away mailbox keeps collecting before deletion (§6.7). Exactly 14 days while `RELAY_SERVES_VAULTS` is true (RELAY-PROTOCOL 0.11.1 §6.7); any other value is refused at start. The default was 7 days before RELAY-PROTOCOL 0.11.0. |
| `RELAY_SERVES_VAULTS` | `true` | The relay serves VettID vaults, so the rules RELAY-PROTOCOL sets for such a relay are checked at start: `RELAY_ROTATION_GRACE` exactly 14 days and `RELAY_MESSAGE_TTL` at most 14 days. Set `false` only for a relay that never serves vaults. |
| `RELAY_MAX_TOKEN_LIFETIME` | `720h` (30 d) | `max_token_lifetime_seconds` (§5.2). Sender-bound tokens with `exp − iat` above this are `token_invalid`. Denylist and tombstone retention use the largest value ever advertised (the stored lifetime mark, §5.5, §6.10). At most `9600h` (400 d), for example for long-lived, low-quota reconnect tokens; a larger value is refused at start unless `RELAY_ALLOW_LONG_TOKEN_LIFETIME` is `true`, since the retention it sets can't be lowered again (see "Lowering the token lifetime limits"). |
| `RELAY_OPEN_TOKEN_MAX_LIFETIME` | `600s` | `open_token_max_lifetime_seconds` (§5.6). This is the cap on `exp − iat` for one-shot open tokens. Up to 7 days is recommended for remote invitations. At most `9600h` (400 d) unless `RELAY_ALLOW_LONG_TOKEN_LIFETIME` is `true`, as for `RELAY_MAX_TOKEN_LIFETIME`. |
| `RELAY_ALLOW_LONG_TOKEN_LIFETIME` | `false` | `true` accepts `RELAY_MAX_TOKEN_LIFETIME` or `RELAY_OPEN_TOKEN_MAX_LIFETIME` above 400 days, up to 100 years. Without it such a value is refused at start: tombstones and denylist entries are kept for the largest limit ever advertised, and the stored lifetime mark is never lowered, so a mistyped limit would hold them for years until the store is edited by hand. |
| `RELAY_MAX_CLAIM_BYTES` | `16384` | `max_claim_bytes` (§6.9). This is the maximum claim body, and a code claim's blob (§6.9.1). |
| `RELAY_PAIR_CODE_KEY_FILE` | | A file holding the pair-code key `k_pc` (§6.9.1): 32 random bytes, base64. With it the relay offers code claims (`"pair_codes": true` in `limits`); without it, with a key that isn't exactly 32 bytes, or with `RELAY_OPEN_TOKEN_MAX_LIFETIME` under `660s` (a vault mints a code pairing's open token for 660 s, VAULT-MESSAGING §6.7.2 and vettid-vault `vault/paircode.go`: the code's 600 s and the token's backdate), it offers none, its pair-code routes answer `404 not_found`, and one line at start says why (naming the variable, never the value). Keep the key in a secret store and give it to the relay as a file (a mounted or injected secret); every relay process of a shared store needs the same one. The key is never logged, and a config printed in full shows `[secret]`. `RELAY_BASE_URL` must then have a canonical `https` form (§6.9.1 `r`). See "Pair-code key" below. |
| `RELAY_PAIR_CODE_KEY` | | The key itself, base64, for local runs only. `RELAY_PAIR_CODE_KEY_FILE` wins if both are set. |
| `RELAY_PAIR_CODE_KEY_SECRET_ARN` | | A Secrets Manager secret whose text is the key, base64. The relay reads it itself, with its own AWS credentials (an ECS task role), at start and every 5 minutes; used only when neither variable above is set. Each read has a 5 s deadline, which ends the read and the Secrets Manager call; the credentials request has a 5 s total timeout of its own on its HTTP client. A read that failed builds the AWS configuration and client again for the next, so a failure at start heals by itself. The first read runs before the relay is ready, so start waits for it (up to its deadline; a stop signal cuts it short). The deadline bounds the wait, not every step behind it: reading local AWS configuration files isn't cut short by it, and a hung credentials request outlives the read in the background until its own timeout ends it, after up to 3 tries (about 20 s). The relay starts whatever the read gives. Until a read succeeds, pair codes are off as without a key, with one warning per read: `pair codes are off: key unreadable` with `var` and `kind` (`the secret is missing`, `access denied`, `timed out`, `not a base64 key of 32 bytes`, `the secret can't be read`, `the AWS configuration can't be loaded`). Once a key is in use, a failed read keeps it (`pair-code key not read again: the key in use stays`). A changed secret is a rotation (see "Pair-code key"). Two gauges exist only with this variable in use (not with a key from the file or the environment, nor when pair codes are off for the open-token limit or the base URL): `relay_pair_code_key_unreadable` is 1 while the last read failed, and `relay_pair_codes_on` is 1 while the relay holds a key. "On" says a key of the right form is held, not that it is the right one: compare the `key_id` in the log across processes. The relay needs `secretsmanager:GetSecretValue` on that secret only (and `kms:Decrypt` if it is encrypted with a customer key). |
| `RELAY_CLAIM_TTL` | `900s` | `claim_ttl_seconds` (§6.9). It's the longest TTL a creator may request with `PUT /v1/claim/ttl/<seconds>`. Up to 7 days is recommended. A bare `PUT /v1/claim` gets min(900 s, this). |
| `RELAY_RATE_IP_RPS` / `RELAY_RATE_IP_BURST` | `100` / `300` | Flood guard on `/v1/*` per client network (the IPv4 address or the IPv6 /64), applied before any parsing. One address may carry a whole vault host: see [Rate limiting](#rate-limiting) for when to raise it. |
| `RELAY_RATE_KEY_RPS` / `RELAY_RATE_KEY_BURST` | `20` / `100` | Per-key bucket, applied once a request is authenticated: owner routes, registration and mailbox deletion. Keyed by the signing key. |
| `RELAY_RATE_REGISTER_RPS` / `RELAY_RATE_REGISTER_BURST` | `1` / `30` | New mailboxes (registrations that create one, and rotations) per client network. Registering an existing key again is free. |
| `RELAY_RATE_SENDER_RPS` / `RELAY_RATE_SENDER_BURST` | `5` / `20` | Per-sender bucket, applied to deposits and blob uploads after the request signature verifies (§5.3 step 7): the token's `sub` is written by the mailbox owner, so a token naming someone else's key can't spend that key's budget. It's keyed by token `sub`, or by `jti` for open tokens. |
| `RELAY_RATE_CLAIM_GET_RPS` / `RELAY_RATE_CLAIM_GET_BURST` | `1` / `10` | Extra bucket for unauthenticated claim fetches, keyed by IPv4 address or IPv6 /64. It resists guessing and scraping. |
| `RELAY_RATE_KEY_BYTES_PER_SEC` / `RELAY_RATE_KEY_BYTES_BURST` | `65536` / `2097152` (64 KiB/s, 2 MiB) | Byte budget per key for what it asks the relay to store. For a deposit the key is the sender's (the token's `sub`, or an open token's signer), proved by the request signature only after the body: an empty budget is refused unread, and the key is charged once the signature verified, with the body's length (into debt if need be). For a claim the key is its creator's (the mailbox owner, proved first). Each vault of a vault host has its own. The burst must hold the largest deposit body and `RELAY_MAX_CLAIM_BYTES`. |
| `RELAY_RATE_IP_BYTES_PER_SEC` / `RELAY_RATE_IP_BYTES_BURST` | `786432` / `8388608` (768 KiB/s, 8 MiB) | The ceiling over all keys of one client network: deposits (charged with their declared length after the token verified, before the body is read; without a `Content-Length`, the largest deposit body) and claims (charged with the creator's key once the claim is authenticated). A deposit or claim that is then not stored (quota, signature, malformed body, store error) gets its charges back. Over either budget, `429 rate_limited` with `retry_after`, a deposit's body unread. Relay-wide: with Valkey, one bucket per network for all relay processes (without Valkey, or while it is unreachable, per process). Its rate and burst must be at least a key's. |
| `RELAY_RATE_BLOB_KEY_BYTES_PER_SEC` / `RELAY_RATE_BLOB_KEY_BYTES_BURST` | `1048576` / `33554432` (1 MiB/s, 32 MiB) | Byte budget for blobs per key: for an upload the sender's key (the token's `sub`, proved by the request signature only after the body), for a download the mailbox owner's (proved first). Each vault of a vault host has its own. An upload is refused unread if its key's budget is empty, but charged to it only once the signature has verified, with the bytes received (into debt if need be), so a token naming someone else's key can't spend that key's budget. The burst holds four blobs of the maximum size. Must hold `RELAY_MAX_BLOB_BYTES`. |
| `RELAY_RATE_BLOB_BYTES_PER_SEC` / `RELAY_RATE_BLOB_BYTES_BURST` | `8388608` / `268435456` (8 MiB/s, 256 MiB) | The ceiling over all keys of one client network, charged for uploads with the declared length (or `RELAY_MAX_BLOB_BYTES` without one) after the token checks (§5.3 steps 1–6), before the body is read, and for downloads together with the owner's key budget (the blob's size, at most a key's burst, after the owner's signature verified; an empty budget refuses a download before the store is read; a download refused by one is charged to neither). An upload that stores nothing gets back only the part of its charge it never sent: every byte that reached the relay stays charged, whatever refused it (body failure, signature, quota, store). One refused a transfer slot (it held none) gets everything back. Over it, `429 rate_limited` with `retry_after`. Relay-wide: with Valkey, one bucket per network for all relay processes (without Valkey, or while it is unreachable, per process). With blobs enabled the ceiling's rate and burst must be at least a key's; every rate and burst must be greater than zero regardless. |
| `RELAY_RATE_WEB_RPS` / `RELAY_RATE_WEB_BURST` | `2` / `20` | Per-source-IP bucket for the web endpoints (§6.11) and every other path outside `/v1/` except `/healthz`. It's separate from the API bucket, so scanners never use up mailbox traffic's budget, and always in-process (per relay process, no Valkey round trip). |
| `RELAY_ANDROID_PACKAGE` | `com.vettid.app` | `package_name` in `/.well-known/assetlinks.json`. |
| `RELAY_ANDROID_CERT_SHA256` | the official VettID app's signing keys | Comma-separated SHA-256 certificate fingerprints for `assetlinks.json`, colon-separated or plain hex, any case (served in uppercase colon form). The built-in default (`config.DefaultAndroidCertFingerprints`: the production upload key and the two staging signers) lets a self-hosted relay open links in the official app with no configuration. Set but empty turns `assetlinks.json` off (404). |
| `RELAY_IOS_APP_IDS` | `3X25CJ86MV.com.vettid.app,3X25CJ86MV.com.vettid.app.staging` | Comma-separated iOS App IDs (`TEAMID.bundle.id`) for `appIDs` in `/.well-known/apple-app-site-association`, in order; spaces and empty items ignored, duplicates dropped, at most 32. The built-in default (`config.DefaultIOSAppIDs`: the official app's production and staging App IDs) lets a self-hosted relay open links in the official iOS app with no configuration. Anything else stops the relay at start. Set but empty turns the document off (404). |
| `RELAY_MAX_COLLECTORS_PER_MAILBOX` | `4` | Concurrent long-polls plus WebSockets per mailbox. |
| `RELAY_MAX_WS_SESSIONS` | `4000` | Open WebSocket collect sessions per relay process, over all mailboxes. An upgrade beyond it is answered `429 rate_limited` with `retry_after` 5; long-poll isn't affected. At about 45 KiB a session the default is about 176 MiB. |
| `RELAY_MAX_WS_SESSIONS_PER_NETWORK` | `1024` | Of those, the sessions of one client network (the IPv4 address or the IPv6 /64) per relay process. The first session of a mailbox is always admitted, so a full network keeps no mailbox behind it from collecting; beyond the maximum a network gets one session per mailbox, up to the ceiling below. Other upgrades are answered `429 rate_limited` with `retry_after` 5. See [Rate limiting](#rate-limiting). |
| `RELAY_MAX_WS_SESSIONS_PER_NETWORK_HARD` | `2000` | The most sessions of one client network per relay process, first sessions of mailboxes included: no network passes it, so one network can't take all of a process's sessions. Must be at least `RELAY_MAX_WS_SESSIONS_PER_NETWORK` and at most `RELAY_MAX_WS_SESSIONS` (set all three when lowering one). A vault host with more vaults than this behind one address on one process needs it raised, or its further vaults must collect by long-poll. |
| `RELAY_REPLAY_CACHE_MAX` | `1000000` | Replay-cache capacity. When it's full, requests are shed with `rate_limited` and no live entries are evicted. |
| `RELAY_SWEEP_INTERVAL` | `60s` | TTL sweeper period. The first pass is jittered. |
| `RELAY_SHUTDOWN_TIMEOUT` | `20s` | Bound on the graceful drain after SIGTERM. |

## Rate limiting

Spec §7.2 has the rules, where each number comes from, and what this
version does not protect against. In short:

- An address is not a client. Every vault on a vault host reaches the relay
  from that host's one address, and phones behind a carrier NAT share
  theirs. So an address is a limit's key only while the caller is
  unauthenticated; after that the **key** is limited (`RELAY_RATE_KEY_*`,
  `RELAY_RATE_SENDER_*`).
- Per network there is the **flood guard** (`RELAY_RATE_IP_*`), first,
  before anything is parsed, so it bounds every signature check, replay
  record and store read; the budget of **new mailboxes**
  (`RELAY_RATE_REGISTER_*`); and two **byte budgets**, which bound what one
  network can make the relay store and move however many keys and
  mailboxes it holds: for deposits and claims a ceiling of 768 KiB/s (burst
  8 MiB, `RELAY_RATE_IP_BYTES_*`) on top of a budget per key, 64 KiB/s
  (burst 2 MiB, `RELAY_RATE_KEY_BYTES_*`), and for blob uploads and downloads a ceiling
  of 8 MiB/s (burst 256 MiB, `RELAY_RATE_BLOB_BYTES_*`) on top of a budget
  per authenticated key, 1 MiB/s (burst 32 MiB, `RELAY_RATE_BLOB_KEY_BYTES_*`),
  so a vault host's vaults don't share one budget (a deposit's or an
  upload's key pays only once its signature has verified). They are charged
  with the declared length before a body is read, and never look at the
  target. The two network ceilings are relay-wide (shared through Valkey
  by every process, like the flood guard); the per-key budgets are per
  process. Nothing else keyed on a network can refuse a request
  that is properly signed by a key with a mailbox. There is no penalty
  state.
- **Code redeems** (limits 14 and 15, §6.9.1), with a pair-code key: 20 per
  10 minutes per IPv4 address, 10 per IPv6 /64, with ceilings of 200 per
  /48 and 1,000 per /32, charged together and relay-wide (Valkey). A
  refused redeem is answered as a miss, `404 code_unknown` at the same
  250 ms hold, never `429`, and touches no code claim. A live code claim
  is cancelled after 32 redeems in its bucket that match nothing. These
  numbers are fixed (chosen; not in the card).
- A vault host of 900 vaults, at three messages a minute each of 4 KB
  (base64 makes 4 KB about 5.5 KB), each crossing the host about twice
  (to the peer's vault, and from a vault to its phone), stores about
  0.5 MB/s: 62% of the network's ceiling; at a message a minute, a fifth.
  Each vault has its own 64 KiB/s (about 12 messages a second) and a
  burst of 2 MiB (about 380 messages at once: a message to 300
  connections). A mass unlock (about two deposits per vault, 10 MB) is
  paced by the flood guard to at most 100 deposits a second, about
  0.5 MiB/s, under the ceiling's rate; the 8 MiB burst is for moments
  above it. The ceiling is shared by all relay tasks, so one network's
  bytes don't multiply with the task count. It bounds bytes, not
  writes: a 4 KB message costs the DynamoDB table about 21 write units
  with its collect and ack, so for small messages the flood guard bounds
  a network's table use (about 2,500 units a second at 100 deposits a
  second of about 5.5 KB, acks included), and a full 900-vault host
  needs about 1,800 to 1,900 by itself. A table capped at 2,000 write
  units a second is too small for one full host, so production's cap is
  being raised to 10,000 (vettid.org's relay data stack); against it
  one network's worst case is about a quarter and a full host about a
  fifth. Size these limits as a share of the table's cap.
- **Blob transfers**: at most 8 per process, of which at most 6 uploads
  (2 are kept for downloads); per mailbox at most 2 uploads and,
  separately, 2 downloads; one upload at a time per sender key and
  mailbox. An upload takes its slot once its body has begun to arrive,
  and every transfer must keep a pace of 16 KiB per 5 s
  (`RELAY_BLOB_PACE_BYTES`) and finish within 5 minutes, or it is dropped
  and its slot freed. When a new upload finds no slot free, the slowest
  evictable upload (fewest bytes over the last 10 s) is cut off with
  `429` and `retry_after` 2, and the new one takes its slot. Evictable
  means older than 5 s, from another network (IPv4 address or IPv6 /48),
  and older than 30 s (`RELAY_BLOB_EVICT_MIN_AGE`) or from a network that
  has held upload slots for that long, gaps under 30 s not counting. So a
  network keeps newcomers out until its 30 s have run, and after that
  only by sending faster than the uploads it would displace. About two
  networks per slot taking turns can still keep newcomers out (spec
  §7.2, "What does not hold"). There is no per-address upload limit: vault hosts upload
  for hundreds of members. Refusals are counted as `blob_slots`,
  `blob_mailbox_slots` and `blob_sender_slots`, cut-off uploads as
  `blob_evicted`.
- **Blob storage per mailbox** (0.9.2, §6.8): an upload is checked
  before its body is read, on its declared length, against the mailbox's
  cap less the room kept for the owner's devices, the sender's share
  (16 MiB in at most 16 blobs) and the token's byte quota. Over what is
  stored, it is refused with `quota_exceeded` (its `quota` member says
  which) and `Connection: close`, holding no slot and charged nothing.
  Uploads in progress on the process count too, but only those holding
  a transfer slot: an upload reserves its declared length when it takes
  its slot (re-checked then) and gives it back when it ends, so an
  upload announced and never sent reserves nothing. Reservations don't
  keep others out: one that stands in the way and belongs to an upload
  that could be cut off (evictable, as for slots) is cut off when the
  new upload takes its slot, and its reservation goes with it at once
  (the fewest such, slowest first; nobody if that would not make room).
  An upload that fits what is stored but not with the reservations of
  uploads that cannot be cut off is answered `429 rate_limited` with
  `retry_after` 2 (they may yet fail), holding no slot and charged
  nothing. The commit
  checks again, atomically, what was stored; it runs to its end (30 s at
  most) even if the client has gone, and one that fails without a
  definite refusal is undone by deleting the blob by its id.
- **Refunds.** A deposit or claim charged to a byte budget and then not
  stored gets its charge back, so a sender retrying against a full
  mailbox doesn't drain its network's budget. A blob upload that held a
  transfer slot and stored nothing gets back only what it never sent:
  holding a slot with a trickle always costs the bytes trickled.
- A **WebSocket session** passes these limits once, at its upgrade. After
  that:
  - It has a window of 128 messages sent and not yet acked. The relay
    leases the next batch of 32 only while it fits (so at least 97 are
    outstanding before it pauses), and goes on when acks arrive or the
    leases end. A session that doesn't ack costs at most 128 leases per
    visibility timeout.
  - A session that leaves messages unacked isn't sent the same ones
    ahead of newer ones for ever. Until their first lease ends, the
    window is what holds newer messages back (with 128 unacked there is
    no room). From then on what it was sent before comes again in
    passes: once per visibility timeout a batch, taken before anything
    else when it is due, from the mailbox's oldest message to the newest
    the session had been sent when the pass began; then the next pass.
    New messages (those after the newest it was ever sent) go out the
    rest of the time. A batch is as large as leaves one batch of the
    window free for new messages, and at least 32: 96 when nothing else
    is outstanding (which needs the previous batch to have been written
    out promptly; a slow reader gets a smaller batch, never under 32).
    So neither kind waits for the other: traffic that never pauses can't
    put a due batch off, and new messages wait only for that batch's
    frames, unless the session itself has left more than 64 unacked.
    An unacked message comes again once in every pass, and a pass over n
    collectable messages is at most ceil(n/32) batches. Batches are one
    visibility timeout apart, or up to two for a session that keeps its
    window full of unacked messages: a pass takes at most ceil(n/32)
    visibility timeouts for a session that acks the new messages it
    gets, 2 × ceil(n/32) in the worst case, and ceil(n/96) for a session
    with nothing else outstanding (128 messages: 2 minutes at the
    default 60 s; a full mailbox of 10,000: about 105 minutes), until
    the message is acked or expires. Order across redelivery isn't
    guaranteed. Another session or a long-poll on the same mailbox
    collects those messages oldest first as always. When a whole pass
    finds nothing to send again, the session is back to plain
    oldest-first.
  - An ack frame that names a message in the window is free, once. Every
    other ack frame (a message received elsewhere, an id acked before or
    after its lease ended, an id that names nothing) is charged like
    `DELETE /v1/mailbox/{msg_id}`: a token of the flood guard and one of
    the key's bucket. If either is empty the session is closed with
    **1013** (try again later) and the reason `rate_limited`.
  - A frame that isn't `{"ack":"<msg_id>"}` with a ULID in upper case
    closes the session with **1008**.
  - A process carries at most `RELAY_MAX_WS_SESSIONS` sessions. Of one
    network it carries `RELAY_MAX_WS_SESSIONS_PER_NETWORK` (1,024), and
    beyond that only the first session of a mailbox, up to
    `RELAY_MAX_WS_SESSIONS_PER_NETWORK_HARD` (2,000), which nothing
    passes. A vault host is one network and each of its vaults a
    mailbox's first session: the projected 900 fit, with room for sessions
    that overlap while clients reconnect; more than 2,000 vaults behind
    one address on one process don't, until the number is raised: the
    rest must collect by long-poll (a client whose upgrade is answered
    `429` should fall back to it; one that only retries the WebSocket
    stays without a collector). The ceiling is per process, so a host
    can hold 2,000 on each. One address that registers mailboxes as
    fast as the new-mailbox budget allows reaches 1,024 sessions on a
    process in about 4 minutes and 2,000 (about 88 MiB) in about 20, and
    no more: it can't fill a process by itself.
  - Refused upgrades are counted in `relay_ratelimit_refused_total` under
    `ws_sessions` (the process is full), `ws_network` (the network is at
    its maximum and the mailbox has a session) and `ws_network_hard` (the
    network is at its ceiling), and at the end of the `rate limits` line
    as `ws_sessions_refused`, `ws_network_refused` and
    `ws_network_hard_refused`.
- On owner routes the mailbox is looked up before the replay record is
  written, so a signed request under a key without a mailbox writes none.
- A deposit's body is read only after its token has verified (§5.3 steps
  1–6 need only headers). A request refused before its body was read is
  answered at once with `Connection: close`. Small bodies (register,
  rotate, denylist, claim: at most 16 KiB), which are read before the
  signature can be checked, have 10 s to arrive (13 kbit/s).
- No limit is an oracle; there is no allowlist.
- With Valkey the buckets are shared by all relay processes, the two
  network byte ceilings included (the web bucket, the per-key byte
  budgets and the per-mailbox collector cap are per process). If Valkey
  is unreachable they fall back to per-process ones of the same size.

**When to raise the flood guard.** A host's steady traffic reaches the
rate (100/s) at about 2,500 idle vaults, 1,100 at a message a minute each,
700 at two: watch `address_busiest_per_min` in the log line below and
raise the rate at 3,000 (half the guard). The burst (300) lets about 100
vaults unlock, or 300 re-poll, in the same instant; more are refused once
and are back within seconds (500 re-polling: 2.5 s; 900: 7 s). It is also
the size of every instantaneous memory cost, so raise it only if
`address_refused` shows for a known host after deploys or mass unlocks.

Metrics (on the metrics listener; the only label is the limiter's name,
nothing identifies a client): `relay_ratelimit_allowed_total`,
`relay_ratelimit_refused_total`, `relay_ratelimit_peak_permille` (how full
the busiest bucket of each limiter got in the last full minute; 1000 means
something was refused), `relay_ratelimit_busiest_per_minute` (requests of
the busiest single network and of the busiest single key). Limiters:
`address`, `key`, `sender`, `register`, `claim`, `web`, and the byte
budgets `bytes`, `blob_bytes` (per network) and `key_bytes`,
`blob_key_bytes` (per key) (for these a request allowed or refused is counted, and
`relay_ratelimit_busiest_bytes_per_minute` has the bytes of the busiest
single network, or key); `relay_ratelimit_refused_total` also has
`blob_slots`, `blob_mailbox_slots`, `blob_sender_slots` and `blob_evicted`. Each process logs one `rate limits`
line a minute with the same figures, the number of networks the flood
guard refused, and `collectors`, `parked` and `ws_sessions`: this line is
what the limits are to be re-sized from. After the WebSocket refusals it
ends with `bytes_peak`, `bytes_refused`, `bytes_busiest_per_min`,
`blob_bytes_peak`, `blob_bytes_refused`, `blob_bytes_busiest_per_min`,
`blob_key_bytes_peak`, `blob_key_bytes_refused`,
`blob_key_bytes_busiest_per_min`, `key_bytes_peak`, `key_bytes_refused`,
`key_bytes_busiest_per_min`, `blob_slots_refused`, `blob_mailbox_slots_refused`,
`blob_sender_slots_refused`, `log_dropped`, `log_suppressed` and
`blob_evicted`.

The simulation behind the numbers is a test:

```sh
go test ./internal/api -run 'TestLoad|TestUnlockStorm' -v
```

The two-process tests (`TestMultiProcess*`: the flood guard and the
per-key limit shared across processes) need DynamoDB Local and Valkey:
they run under `make test-dynamo` and in CI's `shared-backend` job, and a
plain `go test ./...` skips them on purpose.

It puts 100, 500, 900 and 2,000 vaults behind one address, each behaving as
vettid-vault does (a long-poll every 25 s, an ack and a new collect per
message, a deposit per message sent, and the client's retries on 429),
against the real handler chain with a simulated clock, under a single
bucket of 20/s, burst 40 ("old": this code with `main`'s limits, not
`main`'s code) and under the defaults.

## Deployment notes

> **SQLite: single writer.** A relay database must be opened by **exactly one**
> relay process. All writes go through one SQLite connection. That is how
> per-mailbox ULID order equals arrival order and how quotas stay atomic.
> Never point two instances (or two tasks during a rolling deploy) at the
> same file, and never put the file on a network filesystem shared by
> concurrent writers. Configure the container platform to stop the old task
> before it starts the new one. To run several processes for one relay URL,
> use `RELAY_STORE=dynamodb` instead.

- **Graceful shutdown.** On SIGTERM or SIGINT, `/healthz` switches to 503
  and parked long-polls return `{"messages":[]}` immediately. WebSockets are
  closed with 1001 (going away), in-flight requests finish, and the sweeper
  stops. The database closes last. All of this happens within
  `RELAY_SHUTDOWN_TIMEOUT`, so set the platform's stop timeout above it
  (for example ECS `stopTimeout` of 30 s).
- **TLS.** Run the relay behind a TLS-terminating proxy (for example an
  ALB), with `RELAY_TRUST_PROXY=true` so rate limits use real client
  addresses. WebSocket collect needs the proxy to allow upgrades and idle
  connections of at least about 60 s. The relay pings every 30 s.
- **Backups and replication.** The single SQLite file (WAL mode) is the
  relay's whole state: mailboxes, messages, denylists, quota counters and
  blobs. Replicate it with Litestream or similar. Losing it loses only
  undelivered ciphertext and registrations, and re-registration is
  self-service.
- **Metrics.** `/metrics` is served only on `RELAY_METRICS_ADDR`, which is
  loopback by default. A sidecar in the same network namespace (for
  example an ECS awsvpc task) can scrape it. The relay exports these series:
  - deposits and deposit bytes
  - collects and collected messages
  - acks, registrations, revocations and rotations
  - blob puts, gets and deletes, and blob bytes
  - errors, by canonical code
  - parked collectors, WebSocket sessions and active collectors
  - replay-cache size
  - sweeps, and rows removed by kind
  - the draining flag
- **Logs.** Logs are JSON on stdout, one access line per request (at
  debug level for `429` answers, healthy `/healthz` probes and empty
  collects), within the log budget (`RELAY_LOG_INFO_RPS`; successful
  state-changing requests have a budget of their own). Each line
  has the route *pattern* (never the raw path, which contains ids), status,
  error code, sizes, duration and, where relevant, the `msg_id` or
  `blob_id`. Payloads, blob bytes, tokens, signatures, public keys, mailbox
  ids and client IPs are never logged. A test enforces this. For the web
  endpoints the line has the route (`/connect`,
  `/.well-known/assetlinks.json`, `/.well-known/apple-app-site-association`,
  or `unmatched` for every other path),
  never the query, the raw path or `Referer`.
- **Web endpoints** (spec §6.11). `/connect`, `/.well-known/assetlinks.json`,
  `/.well-known/apple-app-site-association` and `/robots.txt` are fixed documents built at startup (the page is
  embedded with `go:embed` from `internal/api/web/`), the same bytes for
  every request: query ignored, `GET`/`HEAD` only (`405` otherwise),
  `Cache-Control: public, max-age=86400, immutable` with a strong `ETag`.
  The page's CSP allows its one inline style and script by SHA-256 hash,
  computed from the embedded page at startup and checked by a test, so
  editing `connect.html` needs no hash bookkeeping. Exact paths only: any
  other spelling is the ordinary `404`, and the relay never redirects
  (non-canonical paths are `404` everywhere). `Strict-Transport-Security`
  is sent when `RELAY_BASE_URL` is `https`, including behind a
  TLS-terminating proxy.

## Multi-process hosting

With `RELAY_STORE=dynamodb` any number of relay processes serve one relay
URL. Nothing about the protocol changes; what one process accepts, every
other process sees, refuses or is woken by.

- **State** is one DynamoDB table (on-demand, TTL attribute `ttl_s`, a
  KEYS_ONLY GSI `due` on `gpk`/`gsk`; `dynamo.CreateTable` is the reference
  definition). Every operation that SQLite does in one transaction is a
  DynamoDB transaction or a single conditional write: deposit + quotas +
  open-token consumption + ULID order; leasing on collect; claim single
  fetch; a code claim's put (with the mailbox's previous one and the
  collision check) and its redeem; rotation. Decisions use strongly consistent reads. Expiry is
  checked on every read; TTL only reclaims space. A message is one item
  (the payload as binary), so `RELAY_MAX_PAYLOAD_BYTES` is capped at
  380,000 with this store.
- **Blob bodies** are S3 objects `blobs/<mailbox>/<blob id>`; metadata (size,
  expiry and sender), the storage quota and each sender's share
  (an item per sender and mailbox listing its blobs) are in DynamoDB. An
  upload's body is streamed to S3 (one `PutObject` of the declared
  length) before its metadata exists: until the commit nothing points at
  it, and an upload that is not committed (signature, quota, failure,
  eviction) has its object deleted. Give the bucket a lifecycle rule that
  expires objects a day after `RELAY_BLOB_TTL` (deleted or purged blobs are
  removed directly; it also removes the object of an upload whose process
  stopped between the body and the commit).
- **Valkey** holds the replay cache (`SET NX PX`, 91 s), the rate-limit
  buckets (one GCRA script on Valkey's clock), and wake-on-deposit signals
  (sharded pub/sub). If Valkey is unreachable, signed requests are shed with
  `429 rate_limited` (a replay is never admitted unchecked), rate limits
  fall back to per-process buckets, and parked collectors re-check the
  store every 5 s. A lost wake signal delays delivery at most until the
  collector's next re-check; it never loses a message.
- **Empty hints.** Always-on collectors re-poll every 25 s, so most
  collects find nothing. Valkey keeps, per mailbox, a deposit version `v`
  (bumped by every deposit *after* its store commit and *before* its wake
  signal) and the version `e` at which a real, strongly consistent query
  last found the mailbox empty, valid until `u`. A collector registers for
  wake-ups, then skips the store only if `e == v` and `u` has not passed.
  `e` is written only if `v` did not change across the query, and `u` is at
  most the moment a leased message can reappear and at most
  `RELAY_EMPTY_SKIP_MAX` later. So a deposit is never skipped unless its
  bump was lost after the store commit (process crash, Valkey failover), and
  then for at most `RELAY_EMPTY_SKIP_MAX`. Any Valkey error, an unsubscribed
  wake bus, or a forced re-check (resubscribe, Valkey outage) means a real
  query. A real query that finds messages clears the hint. Metrics:
  `relay_collect_store_queries_total`, `relay_collect_store_skips_total`,
  `relay_empty_hint_bump_failures_total`.
- **Per-process limits.** `RELAY_MAX_COLLECTORS_PER_MAILBOX`,
  `RELAY_MAX_WS_SESSIONS`, `RELAY_MAX_WS_SESSIONS_PER_NETWORK`,
  `RELAY_MAX_WS_SESSIONS_PER_NETWORK_HARD`,
  `RELAY_MAX_CONCURRENT_BLOB_TRANSFERS`,
  `RELAY_MAX_BLOB_TRANSFERS_PER_MAILBOX`, the per-key byte budgets
  (`RELAY_RATE_KEY_BYTES_*`, `RELAY_RATE_BLOB_KEY_BYTES_*`), the log budget and
  the replay-cache capacity bound each process's own resources. With N
  processes behind a load balancer a key's byte budgets are up to N
  times the configured ones; its network's ceilings
  (`RELAY_RATE_IP_BYTES_*`, `RELAY_RATE_BLOB_BYTES_*`) are not: they are
  shared through Valkey (and per process only while Valkey is
  unreachable). A client that reconnects to another
  process is counted there afresh.
- **Mailbox quotas** are counters updated in the same transaction as the
  write. Acks, expiry and TTL deletions can leave them high; a failing quota
  check recomputes them from the items (at most once a minute per
  mailbox), so the observable limit is the same as with SQLite. Token quotas
  are exact.
- **Deploys.** Processes can start and stop at any time. On SIGTERM a
  process drains as described above; give the load balancer a
  deregistration delay longer than a long-poll (25 s) so clients move to
  other processes without errors.
- **Sweeper.** Each process sweeps; the only work left for it is purging
  rotated mailboxes 10 minutes after their grace period (the cascade
  SQLite does with foreign keys), leaving a tombstone like a deletion's,
  and tombstones when they expire. Purges are idempotent.
- **Mailbox deletion** (§6.10). One transaction marks the mailbox item
  deleted and the counters item dead (and records the tokens-not-before
  time on both); from then on every deposit, blob upload, claim creation
  and denylist write on any process fails its transaction condition, even
  where that process still has the mailbox cached. The process that took
  the request then deletes the partition's contents (blob bodies and the
  mailbox's claims included), bumps the mailbox's empty-hint version and
  publishes a deletion signal on the wake bus: other processes drop the
  mailbox from their cache and end its parked collectors at once (a lost
  signal only delays this until the cache entry expires, ≤ 5 min; their
  collects then see an empty mailbox). The two tombstone items are purged
  by the sweeper when the tombstone expires. Rotation adds the old id to
  the successor's `preds` so a deletion can follow the chain.

## API summary

| Method and path | Auth | Success |
|---|---|---|
| `POST /v1/register` | signed by the key being registered | `201` (new) or `200` (existing): `{mailbox_id, limits, tokens_not_before?}`; `limits.reports_tombstones` is `true`, and `tokens_not_before` is there while a tombstone for the id is held (0.12.0, §6.1) |
| `POST /v1/mailbox/{mailbox_id}` | deposit token + signed by token `sub` (open token: any signer) | `201 {msg_id}` |
| `GET /v1/mailbox?wait=0..25&max=1..100` | owner | `200 {messages:[{msg_id, deposited_at, sender, payload}]}` (defaults: `wait=0`, `max=32`) |
| `GET /v1/mailbox/ws` | owner (at upgrade) | WebSocket: server frames are messages, client frames are `{"ack": "<msg_id>"}` |
| `DELETE /v1/mailbox/{msg_id}` | owner | always `204`, including for another mailbox's message (a no-op) |
| `POST /v1/mailbox/denylist` | owner | `204` |
| `POST /v1/mailbox/rotate` | owner (current key) | `200 {mailbox_id, reports_tombstones_at_rotation, tokens_not_before?}`: the marker is `true`, and `tokens_not_before` is there while a tombstone for the new id is held (0.13.0, §6.7) |
| `DELETE /v1/mailbox` | owner, no body | always `204` (idempotent): the mailbox, its contents and rotated predecessors are deleted |
| `PUT /v1/blob/{mailbox_id}` | deposit token + signed by `sub` | `201 {blob_id, expires_at}` |
| `GET /v1/blob/{blob_id}` | owner of the recipient mailbox | `200 application/octet-stream` |
| `DELETE /v1/blob/{blob_id}` | owner | `204` (idempotent) |
| `POST /v1/blobs` | owner; body `{after?, max?}` (signed, at most 1 KiB) | `200 {blobs:[{blob_id, size, sender, created_at, expires_at}], next?, used_bytes, max_bytes}`: the mailbox's blobs, oldest first, `max` 1–500 (default 100), continued with `after` = `next`. `sender` is absent for blobs stored before 0.9.2 |
| `PUT /v1/claim` | signed by a registered mailbox key | `201 {claim_id, expires_at}` |
| `GET /v1/claim/{claim_id}` | none (rate-limited) | `200 application/octet-stream`. Single fetch: the claim is deleted. |
| `DELETE /v1/claim/{claim_id}` | the creating key | `204` (idempotent) |
| `GET /v1/pair-code/salts` | none | `200 {salts:[{salt_id, epoch, nonce}]}`: the hourly lookup salts listed now, 1 or 2 (§6.9.1). Only with a pair-code key, like the three routes below |
| `PUT /v1/pair-code/{claim_id}` | signed by a registered mailbox key; body `{salt_id, tag, salt, blob}` | `201 {expires_at}` (600 s), or `409 code_taken` (the tag matched a live code claim: both are deleted). The mailbox's previous code claim is deleted first, whatever follows |
| `POST /v1/pair-code/redeem` | none (limit 14); body `{tags:[{salt_id, tag}]}` | `200 {claim_id, salt, blob, expires_at}`, single fetch; every failure `404 code_unknown` with the same bytes. Every answer is sent 250 ms after receipt |
| `DELETE /v1/pair-code/{claim_id}` | the creating key | `204` (idempotent) |
| `GET /healthz` | none | `200` when the DB is reachable and not draining, else `503`. The DB is asked at most once every 2 s per process; requests in between get the last answer |
| `GET /connect` | none (web bucket) | `200 text/html`: the invitation landing page (§6.11). Invitation URLs are `<relay>/connect#<link>`; the fragment never reaches the relay. |
| `GET /.well-known/assetlinks.json` | none (web bucket) | `200 application/json`: Android App Links statement for the VettID app |
| `GET /.well-known/apple-app-site-association` | none (web bucket) | `200 application/json`: iOS Universal Links (`applinks`) for the VettID app, the path `/connect` only (§6.11) |
| `GET /robots.txt` | none (web bucket) | `200 text/plain` |

Error bodies are `{"code", "message", "retry_after"?}`, and a `quota_exceeded`
body also carries `"quota"`: `token`, `mailbox` (the message quota),
`mailbox_blobs` or `sender_blobs` (0.9.2, §7.1; a full denylist answers
without one). HTTP statuses follow
the spec's §7.1 table exactly, and a test parses the table from the spec to
keep them in step:

| Status | Codes |
|---|---|
| 400 | `bad_request` |
| 401 | `signature_invalid`, `timestamp_stale`, `replay_detected`, `token_invalid`, `token_expired` |
| 403 | `token_revoked` |
| 404 | `mailbox_unknown`, `blob_unknown`, `claim_unknown`, `not_found` |
| 409 | `token_used` |
| 413 | `payload_too_large` |
| 429 | `quota_exceeded`; `rate_limited` (with `Retry-After`) |
| 500 | `internal` |

## Pair-code key

Code claims (§6.9.1) are stored under `code_mac = HMAC-SHA-256(k_pc, tag)`,
never the tag or the code. Make the key with `head -c 32 /dev/urandom |
base64`, keep it in the secret store, and give it to every relay process
as the file `RELAY_PAIR_CODE_KEY_FILE`. It never goes into the claim store. Set
`RELAY_OPEN_TOKEN_MAX_LIFETIME` to at least `660s` too: a vault mints a
code pairing's open token for 660 s, and with the default `600s` the
relay sets the key aside, offers no code claims and logs a warning.

- **Rotating** (only when it may be exposed): give every process the new
  key and restart them. With `RELAY_PAIR_CODE_KEY_SECRET_ARN`, change the
  secret instead: each process reads it every 5 minutes, takes the new
  key at the first read that succeeds, and logs `pair-code key changed`
  with the old and new key ids. A process whose reads fail keeps the old
  key, for as long as they fail, and the old key may be the exposed one:
  after a change, check every process's log for the new key id, in
  `pair-code key changed` or in `pair codes are on` (a process that
  restarted logs only the second), and restart any that lacks it. Until all have the new key, a
  code made on a process with one key fails on a process with the other.
  Putting an old key back can make a claim under it that is still live
  redeemable again. Don't turn on automatic rotation for this secret:
  every change ends every live code. Each code claim is filed under the key id of the
  key that made it (the first 8 bytes of `HMAC-SHA-256(k_pc,
  "vettid/pair-code/1/key-id")`, logged at start), and a redeem looks only
  under the current one. So once a process has the new key, every live
  code claim of the old one is unredeemable on it; a process that still
  has the old key, or a request already under way when the key changed,
  can still redeem under the old one.
  They are deleted by their mailbox's next code claim, or at expiry (600 s)
  by DynamoDB's TTL or the SQLite sweep. Their members see their codes
  fail and get new ones. (Chosen; the spec's "deletes all live code claims"
  is being corrected to this.)
- **Removing** it turns code claims off; the routes answer `404
  not_found` and the vaults fall back to the link. With
  `RELAY_PAIR_CODE_KEY_SECRET_ARN`, deleting the secret doesn't: a process
  keeps the key it holds until it restarts.
- **Processes that differ for a while** (one holds a key, another doesn't
  yet, or they hold different keys): `pair_codes` in `limits` can differ
  from one request to the next, and a code's delete can meet a process
  without a key and get `404 not_found`. A vault refuses the code's token
  itself at once, and repeats a delete that failed (once it is in its
  outbox) until a minute after the code's end, so nothing more is needed.

The hourly lookup salt's nonce is random, stored in the store the first
time its hour is listed (2 minutes before it starts), and never derived
from `k_pc`, so the key alone doesn't tell anyone a future salt
(§8 item 11).

## Security notes (spec §8)

- **Order of checks.** Body-size limits apply before signature
  verification, and the per-network flood guard applies before any header,
  token or body parsing. Deposits follow §5.3 exactly, and like blob
  uploads run steps 1–6 on headers alone, so unauthorized deposits and
  uploads are refused before their body is read (with `Connection:
  close`); the body is then read with the limit enforced while reading.
  Per-key limits apply only after authentication.
- **Signature before writes.** Signatures, sender binding
  (`X-VettID-Key == sub`), the ±90 s freshness window and the replay cache
  all come before any database write. Key comparisons are constant-time.
- **Fixed error messages.** Messages are fixed per code and never echo
  request content.
- **No existence oracles.** Every lookup below answers the same way
  whether or not the target exists:
  - Deposits to unknown mailboxes get a byte-identical `mailbox_unknown`
    whatever the token. Owner routes signed by an unregistered key get the
    same response.
  - Unknown, expired and other-mailbox blobs get an identical
    `blob_unknown`.
  - Unknown, expired, deleted and already-fetched claims get an identical
    `claim_unknown`.
  - Ack is always `204`.
- **One-shot open tokens** (§5.6) are consumed atomically with the
  deposit. The record is stored in SQLite until the token's `exp`, so a
  second use is `token_used` even after a restart or a Litestream restore.
  The signer becomes the message's `sender`.
- **Claims** (§6.9) have 128-bit ids drawn from `crypto/rand`. The ids are
  never logged and never appear in metrics: the access log records the
  route pattern only. A claim is fetched and deleted in one SQL statement,
  so concurrent fetches can't both succeed.
- **Blobs.** Blob bytes are never parsed or logged. Storage is capped per
  mailbox and per sender key in each mailbox, and blob metadata (filename,
  type) never reaches the relay. An upload's body is streamed to the
  store (a temporary file next to the SQLite database, or S3) while it is
  hashed; the request signature is verified over that hash once the body
  is whole, and only then is the blob committed. The share is counted by
  the key that signed, so a token naming another key cannot store a blob
  under it. The `owner_device` claim is trusted because a token verifies
  only against the registered key of the mailbox it names (§5.3 step 2,
  with `iss` equal to that mailbox).
- **Cryptography.** Relay keys and deposit tokens stay Ed25519 / PASETO
  v4.public. Post-quantum migration of this layer is deliberately deferred
  (PQC-MIGRATION Phase 3). The relay never sees payload cryptography.

## Spec interpretation notes

Version 0.3.0 of the spec settled most of the questions raised against 0.2:
fractional-second timestamps used verbatim (§4.1), the uniform `204` ack
(§6.5), `iat` strictness and backdating (§5.2), the size check coming first
(§5.3), collect defaults (§6.3), the complete code and status table (§7.1),
and `sub`-revocation semantics (§5.5). Where the spec is still silent, this
implementation chooses as follows:

- **Rotation proof** (§6.7) is an Ed25519 signature by the new key over the
  ASCII bytes of the current `mailbox_id`. During the grace period the old
  mailbox keeps accepting deposits and collects, and it's deleted (with
  its tokens' effect) afterwards.
- **Denylist retention** (§5.5) is the time of revocation, plus the largest
  of `RELAY_MAX_TOKEN_LIFETIME`, `RELAY_OPEN_TOKEN_MAX_LIFETIME` and the
  stored lifetime mark (the largest ever advertised, see "Lowering the
  token lifetime limits"), plus the freshness window.
- **Deletion tombstones** (§6.10) keep the mailbox id, the
  tokens-not-before time (deletion + 90 s) and an expiry of that time plus
  the denylist retention. With SQLite they are a table without a foreign
  key to the mailbox; with DynamoDB, the mailbox and counters items.
- **Rotated-away mailboxes leave tombstones** (§6.7): the sweeper (or a
  re-registration of the old key, whichever removes the mailbox first)
  writes the deletion tombstone with the removal time, so tokens issued
  under the old registration stay refused. Registering a key past its
  rotation grace starts a fresh, empty mailbox (`201`). (Before 0.5.0 it
  answered `200` for a mailbox that no longer resolved, and a swept
  mailbox's key could register again with its old tokens valid.)
- **Tombstones at registration** (0.12.0, §6.1): `limits` carries
  `reports_tombstones: true`, and both `201` and `200` carry
  `tokens_not_before` while a tombstone for the id is held: its
  tokens-not-before time, rounded up to the whole second. Deposits take a
  token's `iat` in whole seconds (a fractional second is dropped) and
  compare it with the unrounded time, which gives the same answer as
  comparing with the rounded one, whatever the token's format. The value
  comes from the registration itself (SQLite: its transaction; DynamoDB: its consistent
  read or write), never from a process's cache. With SQLite the field goes
  once the tombstone is swept. With DynamoDB, a re-registered mailbox keeps
  its tokens-not-before for good (deposits keep checking it), so its `200`s
  keep reporting it.
- **Tombstones at rotation** (0.13.0, §6.7): every rotate `200` carries
  `reports_tombstones_at_rotation: true`, and `tokens_not_before` while a
  tombstone for the successor's id is held: a deleted key, a live key that
  carries an older one, or a key past its rotation grace that the rotate
  removes first. The value is the one registration reports, rounded up
  the same way, and a repeated rotate answers the same. It is read within
  the rotation (SQLite: its transaction; DynamoDB: the value its write
  committed), never from a process's cache. `limits.reports_tombstones`
  stays. In the Go client, `relayclient.Rotate` now returns a `Rotation`
  (before: the new id as a string; it is `Rotation.MailboxID`), and
  `Rotation.Tombstone()` reads the report.
- **Lowering the token lifetime limits.** Tombstones and denylist
  entries are kept for the largest token lifetime the relay has ever
  advertised (RELAY-PROTOCOL 0.12.0 §6.10), not only the limits configured
  now (`RELAY_MAX_TOKEN_LIFETIME`, `RELAY_OPEN_TOKEN_MAX_LIFETIME`): a
  token minted under a larger limit can outlive a lowering. The store
  keeps that high-water mark (SQLite: the `lifetime_mark` table; DynamoDB:
  the `META`/`LIFETIME` item), raised at every start and never lowered,
  shared by every process. A start with lower limits logs so at WARN and
  keeps the larger retention; the advertised limits are the configured
  ones. A deletion or revocation reads the stored mark when it is made,
  so a process started before another raised the limits still uses the
  larger retention; so does DynamoDB's removal of a rotated mailbox. A
  repeated deletion never shortens a tombstone. So that a mistyped limit
  can't raise the mark, a limit over 400 days is refused at start unless
  `RELAY_ALLOW_LONG_TOKEN_LIFETIME` is `true`, and one over 100 years
  always is (the retention arithmetic would overflow). Those two limits
  are the config's, checked at start before the store opens; the store
  itself enforces only its own bound: a mark below zero or over 100
  years is never stored. A stored one (raised before this check, or
  edited by hand), or one that isn't a whole number of milliseconds, is
  refused wherever it is read: the relay doesn't start, and deletions,
  revocations and the removal of rotated mailboxes fail, until it is
  reset. A start replaces a smaller one (negative, a fraction) with its
  limits, and logs the old value at WARN. A stored mark over 400 days and over the limits configured now
  is logged at WARN at start.
  - **Resetting the mark** (after a mistaken huge limit): set the
    `lifetime_mark` row (SQLite; stop the relay first) or the
    `META`/`LIFETIME` item's `life_ms` (DynamoDB; it must stay a Number),
    in milliseconds, to the largest limit under which unexpired tokens can
    still exist, never below the larger of the two limits configured now.
    For example: a 400-day limit, then a one-day typo of 4000 days, then
    limits lowered to 30 days. If no owner registered while 4000 days
    was advertised, reset to 400 days, not 30, or tokens minted under the
    400-day limit lose their retention. If one did, its tokens may live
    4000 days: keep the mark at 4000 days until they can have expired,
    or a revoked one's denylist entry lapses early. Lower it further only once every token minted under the
    larger limit has expired; earlier, revoked or deleted keys' tokens
    could work again. Before you restart, make sure no task still runs
    with the larger limit and `RELAY_ALLOW_LONG_TOKEN_LIFETIME`, or with a
    version before this check: its next start raises the mark again. Then
    restart every relay task, so none keeps the old mark in memory.
    - A stored mark below zero or over 100 years, or one that isn't a
      whole number of milliseconds, is refused wherever it is read, and
      the error names this section. A start replaces a smaller number
      with its own limits, so the start stops only for a larger one, or
      one that isn't a number. For a mark over 100 years: if tokens
      minted under that limit may still be live, set it to
      `3153600000000` (100 years, the most the relay accepts); otherwise
      reset it as above.
    - Entries written while an overflowed mark was in effect, before this
      check existed, got a retention that had already run out. They
      expired at once, and a reset doesn't bring them back.
    - While the mark is bad, SQLite's sweep fails too. It fails closed:
      nothing is removed early, but expired content stays on disk until
      the mark is reset.
  - **Limits lowered before this version:** the mark starts at the limits
    configured at the first start with this version. If they were lowered
    earlier, start once with the old (larger) limits, or set the mark by
    hand to them, until every token minted under them has expired.
  - **SQLite rollback:** this change moves the schema to version 6 (one
    added table), so an older binary refuses the database;
    `PRAGMA user_version=5` lets it open again. Before upgrading again, set
    `PRAGMA user_version=6`: the table is still there, and migration 6
    would fail creating it.
- **Open tokens and blobs.** One-shot open tokens are refused for
  `PUT /v1/blob` with `token_invalid`. §5.6 grants "exactly one deposit".
  §6.8 says blob authorization is "identical to deposit", but letting a
  bearer token upload a large blob is not needed for first contact, so the
  relay refuses it.
- **Open tokens and rate limits.** For open tokens, the per-sender rate
  bucket is keyed by the token's `jti`: an open token has no fixed sender
  and is single-use.
- **Claim TTL.** The TTL is part of the signed path
  (`PUT /v1/claim/ttl/<seconds>`, canonical decimal between 1 and
  `claim_ttl_seconds`). Anything else is `bad_request`; it is not clamped.
  The unsigned `X-VettID-Claim-TTL` header from an early 0.3 draft is
  refused with `bad_request`.
- **Claim limits.** Empty claim bodies are `bad_request`. Claims count
  toward the creating mailbox's `RELAY_MAILBOX_MAX_BLOB_BYTES`, together
  with blobs deposited to it.
- **Blob storage.** With SQLite, blobs are kept in the database file (a
  separate table behind the `BlobStore` interface) rather than as files on
  disk, which §6.8 says SHOULD be used. This is deliberate: one file is the
  entire state for replication. An upload's body is staged in a temporary
  file in the process's own folder next to the database
  (`.relay-blob-staging-*`, locked while the process runs; folders whose
  lock is free are removed at start; this needs working file locks
  (`flock`) on that filesystem: local disks, EFS and NFSv4 have them, and
  without them the relay fails to start, not quietly) while it arrives and read into the database
  at the commit (one body at a time: the store has one writer); a blob is
  loaded whole to be served, as §6.8 allows. With DynamoDB, blob bodies are
  S3 objects, outside the message store as §6.8 recommends, streamed both
  ways.
- **Blob quotas before the body** (0.9.2, §6.8). §6.8 places the checks
  "in §5.3 step 8, after the signature", but the signature covers the
  body's hash and the checks must come before the body: so before the
  body they are made for the token's `sub` (which the mailbox owner wrote),
  after steps 1–6 and before the byte budgets (a refused upload is charged
  nothing), and made again atomically at the commit, after the signature,
  for the key that signed. A missing `Content-Length` is `bad_request`
  before the token is looked at, like the size limit. When several
  quotas are exceeded the answer names, in this order, `mailbox_blobs`,
  `sender_blobs`, `token` (for deposits `mailbox`, then `token`): the
  storage that only the owner can free before a token the sender may
  renew. Uploads in progress on the same process that hold a transfer
  slot count with their declared length; a refusal due only to them is
  `rate_limited` (retry_after 2), not `quota_exceeded`. A full denylist's `quota_exceeded` carries no `quota`
  member (none of the four fits).
- **The owner's list** (`POST /v1/blobs`). An empty body is `{}`; `max` is
  an integer from 1 to 500 written in canonical decimal and `after` a
  blob id, anything else `bad_request` (not clamped); unknown members are
  ignored. `created_at` is when the blob was committed (for DynamoDB
  items from before 0.9.2, its id's time); `used_bytes` is what the cap is
  checked against (with DynamoDB, the mailbox's counter, recomputed at
  most once a minute on a first page).
- **Revoked `jti` and `sub` values** are checked against the token's own
  claims. `sub` values are canonicalised (strict padded base64 of the
  32-byte key).

## Development

```sh
make test          # go test ./...
make race          # go test -race ./...
make lint          # go vet + staticcheck (pinned, via go run)
make fuzz          # each fuzz target for FUZZTIME (default 20s)
make scan          # gitleaks over history
make image         # docker build
make test-dynamo   # starts DynamoDB Local + Valkey (memory-capped containers),
                   # runs the shared-store tests, then removes the containers
```

`make test-dynamo` runs the store conformance suite on DynamoDB, the Valkey
coordination tests, the whole API suite on DynamoDB, and a two-process e2e
(the relay binary started twice on one table and one Valkey): wake-on-deposit
across processes for long-poll and WebSocket, one open token raced from both
processes, one claim fetched concurrently from both, a request replayed to
the other process, shared rate limits (the flood guard, the per-key limit,
claim fetches, the network byte ceilings for deposits and blob uploads), and a process stopping mid-test.

Layout:

- `cmd/relay`: the server.
- `cmd/relayctl`: the CLI client.
- `internal/api`: handlers, middleware and authorization.
- `relayauth` (public): mailbox ids, signed requests, replay cache and PASETO v4.public.
- `internal/store`: the `Backend` interface and the SQLite store, including blobs.
- `internal/store/dynamo`: the DynamoDB + S3 store; `internal/store/storetest`: the conformance suite both stores pass.
- `internal/coord`: Valkey replay cache, rate limits and wake-on-deposit for multi-process relays.
- `internal/sweep`: the TTL sweeper.
- `internal/ratelimit`, `internal/metrics` and `internal/config`.
- `relayclient` (public): the reference client, imported by vettid-vault. Inject `HTTP` to change transport (e.g. a vsock dialer).
- `test/e2e`: the two-principal integration test, and the two-process test on the shared store.

## License

AGPL-3.0-or-later. See [LICENSE](LICENSE).
