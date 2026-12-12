# mTLS first slice (Node/Go, 2026-12-13)

> **Update 2026-12-13**: Rust mTLS parity landed in
> [`rust-mtls-pipe-acl-20261213.md`](./rust-mtls-pipe-acl-20261213.md). The
> "Rust mTLS is NOT_IMPLEMENTED" statements below describe this Node/Go slice only.

**Status**: implemented and locally verified on Windows. Base `master` `37372fa`; branch
`feat/mtls-first-slice` in worktree `mail-fabric-mtls`. Protocol `mf/1.0.0` (wire `mf/0`)
is unchanged: no frame, handshake, envelope or trust-file semantics moved.

**Scope**: opt-in client-certificate verification for `tls://` and `wss://` in the Node and
Go implementations. The ACL / named-pipe hardening from the earlier combined branch is
**not** part of this slice. Rust remains server-authenticated only.

## Flags and semantics

| Side | Flag | Rule |
|---|---|---|
| Server | `--tls-client-ca <pem>` | Enables mTLS. Client certificates are requested and verified; a certificate chained to this CA and currently valid is mandatory. No client CA means no client certificate is requested (server-auth-only behavior). |
| Server | `--tls-cert` / `--tls-key` | Required for any TLS listener, as before. `--tls-client-ca` on a plaintext endpoint is `E_TLS_CONFIG`. |
| Client | `--tls-client-cert` / `--tls-client-key` | Presented for mTLS. Both are required together; a half pair is `E_TLS_CONFIG` and never silently downgrades to no certificate. |
| Client | `--tls-ca` / `--tls-server-name` | Server certificate pinning is unchanged (pinned CA, hostname/IP, TLS 1.2 floor). |

Rejections happen during the TLS handshake, before the mf hello or any frame:

| Case | Result |
|---|---|
| valid client certificate | handshake accepted; `hello.transport.tls` carries `peer_subject_cn`, `peer_fingerprint`, `authorized: true`; envelopes are admitted normally |
| no client certificate | rejected |
| certificate signed by an unknown CA | rejected |
| expired client certificate | rejected |
| self-signed client certificate | rejected |

The ready line and `hello.transport.tls` add `client_cert_required` and `client_ca_count`;
the client reports its own `client_cert_subject_cn`, `client_cert_issuer_cn` and
`client_cert_fingerprint`. In TLS 1.3 the server can send its Finished before validating the
client certificate, so a rejected client may see a post-handshake alert or close; the
client reports that as `E_TLS` (`TLS channel failed before hello`) and no mf hello is
accepted.

## Implementation anchors

- `packages/core/impl/node/src/transport/tls.mjs` — `loadClientMaterial`, `serverTlsOptions`,
  `clientTlsOptions`, TLS facts.
- `packages/core/impl/node/src/transport/server.mjs` — `tlsClientCa` wiring.
- `packages/core/impl/node/src/transport/client.mjs` — client certificate and pre-hello
  TLS-channel failure mapping.
- `packages/core/impl/go/internal/transport/tls.go` — client material, client CA pool,
  `RequireAndVerifyClientCert`.
- `packages/core/impl/go/internal/transport/server.go` — `TLSClientCAFile`,
  `TLSHandshakeError` hook, mTLS facts.
- `packages/core/impl/go/internal/transport/client.go` — client certificate and pre-hello
  TLS-channel failure mapping.
- CLI: `transport-serve --tls-client-ca`; `transport-send`/`transport-deliver`
  `--tls-client-cert`/`--tls-client-key` (Node and Go).

## Tests

Synthetic CAs/leaves are generated in memory/temp dirs by
`packages/core/conformance/l3/tls-fixtures.mjs` (`issueClientCert`, `writeClientMaterial`);
no private key is committed.

| Command | Result |
|---|---|
| `node --test packages/core/impl/node/test/transport.test.mjs` | 17 pass, 1 skip (unix on win32), 0 fail; includes the mTLS matrix over `tls://` and `wss://` |
| `go test ./internal/transport -count=1` | pass; `TestMTLS` covers valid/no-cert/unknown-CA/expired/self-signed over `tls://` and `wss://` and records server-side verification reasons through `TLSHandshakeError` |
| `node packages/core/conformance/l3/run-l3.mjs` | 227/228 pass; all 44 new `mtls.*` cases pass; the one failure is `status.rust` because the Rust binary is not built in this fresh worktree (`NOT_RUN`, unrelated to mTLS) |

The Go `unknown-ca` case is signed by a different key carrying the trusted CA's
distinguished name so the Go client offers it (Go filters certificates on the server's
acceptable-CA list). The self-signed case drives the server with a raw `tls.Client` that
offers the certificate unconditionally, so the server's verification failure is exercised
rather than skipped.

## Limits / next

- No peer/topic/principal authorization and no ACL changes; the named-pipe ACL slice stays
  separate.
- No CRL/OCSP distribution; mTLS trust is a pinned CA file, like server trust.
- Client-side error detail for post-handshake mTLS rejection is opaque on some TLS 1.3
  stacks; server-side detail is available to Go through `TLSHandshakeError` and to Node
  through the `tlsClientError` event where OpenSSL provides a reason.
- Rust mTLS is `NOT_IMPLEMENTED`.
- WSL/Linux runtime rows were not run from this Windows session; the desktop 5656 session
  owns that verification.
- No push from this worktree.

## Rollback

```powershell
git -C <repo> worktree remove ..\mail-fabric-mtls
git -C <repo> branch -D feat/mtls-first-slice
```

The branch is local and unpushed; removing it leaves `master` at `37372fa` untouched.
