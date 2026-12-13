# TestMTLS flake follow-up (Go, 2026-12-14)

**Status**: fixed and locally verified on Windows. Base `master` `1968d5c`; branch
`fix/mtls-flake-20261214` in a dedicated worktree. No push. Protocol `mf/1.0.0` (wire `mf/0`)
is unchanged: no frame, handshake or trust-file semantics moved.

## Symptom

`go test ./internal/transport -run '^TestMTLS$' -count=1` intermittently failed at the
`no-cert` case:

```
tls no-cert: server reason "EOF" does not contain "certificate"
```

Rate at base: **2/40** separate process runs and **5/100** repeated runs in one process
(Windows, `go1.27.5 windows/amd64`, 2026-12-14 04:04-04:07 +08:00). The M3.2 bench run had
already recorded 3/20 and flagged the follow-up in
[`quic-bench-20261214.md`](./quic-bench-20261214.md).

## Root cause

Test-side error-attribution race, not a protocol, timeout or data-race defect.

1. The negative "client certificate without its key" case calls `ConnectClientOpts`; it used
   to dial the TCP endpoint **before** loading the client certificate/key.
2. The dialed socket was closed on the `E_TLS_CONFIG` path, before any TLS bytes were sent;
   the server's `TLSHandshakeError` hook recorded `EOF` for that probe connection.
3. `waitHandshakeError` returned the newest error after its `before` index, so that EOF could
   be attributed to the next case (`no-cert`), whose own rejection reason is
   `tls: client didn't provide a certificate`.

Per-run instrumented logs showed one extra dial and one server-side EOF between the
valid-client and no-cert phases on every failing run; the TLS rejection itself was correct.

## Fix

- `packages/core/impl/go/internal/transport/client.go` — for TLS-overlay endpoints, validate
  CA/certificate/key material (`clientTLSConfig`) before `dialEndpoint`. A configuration error
  now opens no socket.
- `packages/core/impl/go/internal/transport/mtls_test.go` — `waitHandshakeError` waits for the
  expected rejection substring (and lists every observed reason on timeout) instead of taking
  the newest error.
- New `TestConnectClientConfigErrorDoesNotDial` pins the ordering: a half pair against a
  released port must return `E_TLS_CONFIG`, not a connection error.

Negative cases still assert the client-side `E_TLS` and the server-side rejection reason.

## Verification

| Check | Result |
|---|---|
| Before: 40 separate runs | 2 failed (`tls no-cert ... EOF`) |
| Before: 100 in-process runs | 5 failed |
| After: 200 in-process runs | 200 pass, 0 fail |
| After: 200 separate runs | 200 pass, 0 fail |
| `go test ./internal/transport -count=1` | pass (9.6s inside `go test ./...`) |
| `go test ./...` | all packages pass |
| `go test ... -count=50` with `GOMAXPROCS=1` | pass |
| `go vet ./...`, `go build ./...` | exit 0 |
| `go test -race` | not run: no gcc/cgo toolchain on this host |

Stress logs are kept outside the repo (obs evidence, `mtls-flake-20261214`). Re-run:
`go test ./internal/transport -run '^TestMTLS$' -count=200`.

## Limits

- The flake was a test-attribution problem, not an environment problem; no CI threshold or
  gate change is needed, and the test stays in the normal `go test ./...` gate.
- No production service, shared port, database or DSH resource was touched. No push.
