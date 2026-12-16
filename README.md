# mail-fabric (working name)

**Cross-platform message fabric for agents.**

`mail-fabric` is a local-first message fabric for agent and session messaging: sending,
delivery and routing across platforms, processes and networks. The protocol is frozen as
`mf/1.0.0` (wire `mf/0`); the implementations are an early P2 skeleton.

The current published release is [`v0.1.0-beta.1`](docs/releases/v0.1.0-beta.1.md), the
first public beta; the tag is pushed and the repository is public. A second release
candidate, [`v0.1.0-beta.2`](docs/releases/v0.1.0-beta.2.md), is prepared locally (not
tagged, pushed or published); see its
[tag/signing plan](docs/releases/v0.1.0-beta.2-tag-signing-plan.md). The protocol and wire
shape are unchanged from the freeze. Release tooling and the release gate are documented
in [`docs/release-engineering-20261213.md`](docs/release-engineering-20261213.md).

> **Working name.** `mail-fabric` is an internal codename. No public product name, npm
> scope, domain or trademark has been selected or verified. See
> [`docs/naming-decision-20261211.md`](docs/naming-decision-20261211.md). The tagline above
> is fixed and independent of the final name.

## What it is

- **Agent/session messaging.** Message sending, delivery and routing between agents and
  sessions, across processes, platforms and networks.
- **A frozen wire protocol + conformance suite.** The `mf/1.0.0` protocol is language
  neutral, with reproducible vectors and a shared conformance harness.
- **Three implementations.** Node, Go and Rust implementations pass the same L1 suite and
  the shared L2 slice; Node and Go implement the transport matrix, Rust implements the
  loopback/IPC, TLS and WebSocket bindings.
- **Local-first transports.** Loopback TCP/IPC, raw TLS, WebSocket `ws`/`wss`, Windows
  named pipes and Unix sockets (Node/Go), with one pinned-CA/hostname verification model.
- **Durable delivery state.** Ed25519 envelope signatures, dedup/replay protection and a
  durable spool in all three implementations; ack outbox, receipt state machines and
  crash-recovery tests on the Node/Go transport path. The Rust sender outbox/receipt
  state machine is still `NOT_IMPLEMENTED`.
- **Optional adapters.** Runtime-specific integrations live under `adapters/`; the core
  does not depend on them.

## What it is not

- **Not an email system or an MTA.** There is no SMTP/IMAP, no internet-mail relay, no
  mailbox hosting and no maildir service. The name is not a claim about email.
- **Not a DSH plugin.** DSH integration is an optional, read-only migration adapter under
  [`adapters/dsh-v1/`](adapters/dsh-v1/). The core does not import `@deepseek-ai/*`,
  `dsh-session-mail` or `cordis`, does not read the DSH mailbox and runs without DSH
  installed; `npm run boundary:check` enforces this boundary.
- **Not a `.session-mailbox` implementation.** The v1 mailbox is a migration source only.
  No live `.session-mailbox`, `owner.json`, `.credentials.yaml`, DPAPI or key store is read.
- **Not production software.** There is no service unit, no public-network bind by default,
  no security audit and no compatibility guarantee beyond the frozen protocol.

## Repository layout

| Path | Purpose |
|---|---|
| [`spec/`](spec/) | Frozen `mf/1.0.0` protocol, schemas and synthetic vectors; pinned by [`spec/freeze-mf-1.0.0.json`](spec/freeze-mf-1.0.0.json). |
| [`packages/core/`](packages/core/) | Core workspace package: conformance harness, Node/Go/Rust implementations, boundary guard and benches. |
| [`adapters/dsh-v1/`](adapters/dsh-v1/) | Optional read-only synthetic v1→v2 migration adapter; no live mailbox or credential access. |
| [`migrate/`](migrate/) | Deprecated compatibility shim that delegates to `adapters/dsh-v1/`. |
| [`scripts/`](scripts/) | Freeze, evidence and OSS hygiene tooling. |
| [`docs/`](docs/) | Architecture, boundary, transport, conformance and milestone records. |

## Quick start

Prerequisites: Node.js >= 20. Go 1.22+ and a Rust toolchain are needed only for those
implementations. The JavaScript/Node path has no npm runtime dependencies.

```powershell
npm run verify:freeze     # spec tree matches the mf/1.0.0 manifest
npm run lint:spec         # L0 static spec lint: must stay 135/135
npm run boundary:check    # core/adapter boundary; exit 1 on violation
npm test                  # Node unit tests, boundary guard and hygiene tests
npm run conformance:node  # Node L1 conformance
```

To run all three implementations against the strict L1 harness, build the Go and Rust
binaries first (their `mf-impl.json` files record the exact build and run commands), then:

```powershell
npm run conformance:all
```

The Node implementation can also be driven directly:

```powershell
node packages/core/impl/node/src/main.mjs manifest
node packages/core/impl/node/src/main.mjs transport-status
```

## Protocol and conformance

The protocol is defined by [`spec/protocol-v0.md`](spec/protocol-v0.md); the release
manifest [`spec/freeze-mf-1.0.0.json`](spec/freeze-mf-1.0.0.json) records the SHA256 of
every spec artifact. `npm run verify:freeze` fails if any frozen file changes. Changing
the protocol requires a new owner-approved release and a new manifest, not an edit to
`spec/`.

Recorded verification (2026-12-12, M3 layout; see
[`docs/m3-monorepo-layout-20261212.md`](docs/m3-monorepo-layout-20261212.md) and the
earlier milestone records):

| Gate | Result |
|---|---|
| L0 static spec lint | 135/135 |
| Node L1 | 161 pass, 0 fail, 9 skipped |
| Node + Go + Rust strict L1 | 213 pass, 0 fail, 9 skipped |
| Shared L2 slice (Ed25519 verify, dedup/spool) | 33/33 |
| L3 transport/security/state-machine matrix | 162/162 |

Conformance is evidence of interop for the covered cases, not a Broker compliance
certificate. The Rust named pipe/Unix socket runtime on this host and the Rust
sender outbox/receipt state machine remain explicit `NOT_IMPLEMENTED` slices;
QUIC is implemented in Go and behind the Rust `quic` feature, while Node QUIC
remains `NOT_IMPLEMENTED`.

## Security

Security policy, reporting and scope: [`SECURITY.md`](SECURITY.md).

Current guarantees and limits:

- TCP binds loopback only (`127.0.0.1`); wildcard/public binds are refused.
- TLS is server-authenticated by default (pinned CA, hostname/IP verification, TLS 1.2
  floor). Node, Go and Rust also support opt-in mTLS: `--tls-client-ca` makes a currently
  valid client certificate chained to that CA mandatory; clients present
  `--tls-client-cert`/`--tls-client-key`. Without mTLS, envelope signatures remain the
  client identity proof.
- QUIC is implemented in Go over quic-go (`quic://`, TLS 1.3, ALPN `mf/0`, pinned CA)
  and in Rust behind the opt-in `quic` Cargo feature over quinn/rustls; the Rust default
  build reports `NOT_IMPLEMENTED` and needs no C toolchain. Go↔Rust QUIC interop
  (accepted + duplicate + replay) is measured in both directions; Node QUIC remains
  `NOT_IMPLEMENTED` and fails closed. See
  [`docs/go-quic-20261213.md`](docs/go-quic-20261213.md) and
  [`docs/quic-spike-20261213.md`](docs/quic-spike-20261213.md). The experimental
  optional `@matrixai/quic` Node binding was removed on 2026-12-13 after a
  supply-chain review: [`docs/node-quic-supply-chain-review-20261213.md`](docs/node-quic-supply-chain-review-20261213.md).
- Test certificates and keys are generated in temporary directories; no production key
  store, DPAPI or `.credentials.yaml` is read, and no private key is committed.
- No production deployment, Windows service or systemd unit is provided.
- Mailbox content is untrusted input; nothing in the repository executes message bodies.

## Status and limitations

- **Early P2 skeleton, not production, not audited.** Interfaces other than the frozen
  protocol may change before 1.0.
- Named pipe and Unix socket coverage is per implementation and platform: Node, Go and Rust
  enforce a protected Windows named-pipe DACL (current user + LOCAL SYSTEM, verified on the
  live pipe); see [`docs/rust-mtls-pipe-acl-20261213.md`](docs/rust-mtls-pipe-acl-20261213.md).
- Journal rotation/retention/compaction is Node/Go only and disabled by default; Rust keeps
  the single-file journal with startup recovery. Enabling retention bounds the dedup/replay
  window to the retained segments. See
  [`docs/journal-retention-20261213.md`](docs/journal-retention-20261213.md).
- Peer/topic/role policy, online revocation distribution, a production local API binding
  and the local realm/Windows client are later slices.
- The boundary guard is a read-only static source/metadata scan. It does not prove runtime
  isolation, and it does not scan this `README.md` or the historical `docs/`.
- The project name is undecided and the repository has no public remote; nothing here is
  published or deployed.
- The internal alpha `v0.1.0-alpha.1` is a local tag only; it was not pushed, published to
  npm or released on GitHub. See
  [`docs/releases/v0.1.0-alpha.1.md`](docs/releases/v0.1.0-alpha.1.md).

## Migration from `dsh-session-mail` v1

The v1 mailbox is a predecessor, not the core model. The optional adapter reads an
explicit synthetic input file and writes a staging output; it never discovers or opens the
live v1 mailbox, role roster or credentials.

```powershell
npm run adapter:migrate:dry   # canonical synthetic v1 importer, no mailbox access
npm run migrate:dry           # deprecated shim, same synthetic output
```

Details: [`adapters/dsh-v1/README.md`](adapters/dsh-v1/README.md) and
[`docs/migration-import-20261211.md`](docs/migration-import-20261211.md).

## Contributing

Contributions are welcome within the project boundary above. Read
[`CONTRIBUTING.md`](CONTRIBUTING.md) for setup, tests, commit conventions and review
expectations. This project follows the [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).
Security issues must go through [`SECURITY.md`](SECURITY.md), not a public issue.

## License

MIT (proposal; see [`LICENSE`](LICENSE)). Contributions are accepted under the same
license (inbound = outbound); no CLA is required. The copyright holder line is provisional
and must be confirmed before a public release; the open inputs are listed in the
[`v0.1.0-alpha.1` release notes](docs/releases/v0.1.0-alpha.1.md#open-release-inputs-not-closed-in-this-alpha).
