# Security policy

## Project status

`mail-fabric` is a pre-release P2 skeleton. It is not deployed as a service, has no
production users and has not been security-audited. The protocol is frozen as
`mf/1.0.0`; the Node/Go/Rust implementations are reference/skeleton quality.

## Supported versions

| Version | Supported |
|---|---|
| `master` (pre-release P2 skeleton) | Best-effort security fixes before 1.0 |
| Published releases | None yet |
| Frozen `mf/1.0.0` spec | Errata only through a new owner-approved release; the frozen tree is not patched in place |

No production support is offered.

## Reporting a vulnerability

**Do not open a public issue for a security report.**

Use GitHub's private vulnerability reporting on the repository:
**Security** tab → **Report a vulnerability**. The maintainer is **@fleetingold**.

No dedicated security email is configured. Do not send secrets, live mailbox
content, credentials or private keys in a report.

Please include:

- the affected component (spec, conformance, Node/Go/Rust implementation, adapter, CI or
  tooling), version or commit;
- a minimal reproduction, including the exact command and input class (synthetic only);
- the impact and who could trigger it (local process, local user, remote peer);
- whether the issue is remotely reachable or requires local access;
- logs with credentials, tokens and personal data removed.

Never attach live mailbox content, `.credentials.yaml`, DPAPI material, private keys or
production logs.

## What to expect

- Acknowledgement within 5 business days.
- Initial assessment and severity triage within 10 business days.
- A coordinated disclosure target of 90 days after the report, or a shorter period agreed
  with the reporter.
- Credit in the advisory if desired. We will not name a reporter without consent.
- No bug bounty is offered.

## Scope

In scope:

- protocol canonicalization, envelope/signature verification, replay and dedup semantics;
- SAK/certificate chain validation and trust pinning;
- transport handshake/framing, TLS/WebSocket verification, named pipe and Unix-socket
  endpoint handling;
- key generation/storage and file-permission handling in the tested scope;
- ack outbox, receipt state machines and crash recovery;
- bypasses of the core/adapter boundary guard or the read-only adapter guarantee;
- credential or private-data exposure in this repository or its history;
- supply-chain issues in the zero-dependency JavaScript path or declared Go/Rust
  dependencies.

Out of scope:

- the DSH product, `dsh-session-mail` v1 internals and production DSH infrastructure;
- email, SMTP/IMAP, MTAs and mailboxes as a service (this project is none of those);
- attacks that require a compromised local machine, administrator/SYSTEM access or
  physical access, unless the project claims to defend against them;
- denial-of-service through unbounded local resources when the attacker already controls
  the local process;
- vulnerabilities in third-party dependencies that are already public and have an
  upstream fix (still welcome as a report, but handled as a dependency update);
- social engineering and spam.

## Safe harbor

We support good-faith security research that stays within this policy. We will not pursue
legal action for accidental, good-faith violations of this policy, and we will work with
you to understand and resolve the issue. This is not a waiver of any third party's rights.

## Test boundaries

- Test only systems you own or are explicitly authorized to test.
- Keep tests local and loopback-only. Do not touch a live mailbox, role roster,
  `.credentials.yaml`, DPAPI store, key store or production service.
- Use synthetic fixtures and temporary test keys only; never commit or share real keys.
- Do not run volumetric or destructive denial-of-service tests, and do not test against
  other users' deployments.

## Rust QUIC (opt-in)

QUIC is not part of the default Rust build. It is compiled only with
`cargo build --features quic` and adds `quinn 0.11.12`, `quinn-proto 0.11.19`,
`rustls 0.23.48`, `ring 0.17.14` and `tokio 1.54.2` (plus their closure). The
default build keeps the pure-Rust RustCrypto TLS provider and needs no C
toolchain. See `docs/rust-quic-supply-chain-review-20261213.md`.

Patch policy:

- `Cargo.lock` is authoritative and all CI/feature builds use `--locked`; no
  git or path dependencies are accepted for the QUIC closure.
- Update `quinn` within 0.11, `rustls` within 0.23, `tokio` within 1 and `ring`
  within 0.17 by a reviewed `cargo update -p <crate> --precise <version>`,
  followed by the full default and `--features quic` test runs.
- Check OSV/RUSTSEC before each release and when an advisory is published. A
  reachable high/critical advisory blocks release of a feature build until it
  is patched or the feature is disabled; an unreachable advisory is recorded
  with its reachability rationale.
- The feature is experimental and non-default; it makes no production,
  cross-implementation or audited-cryptography claim.

## Known security limitations

These are documented limitations, not vulnerabilities by themselves:

- TLS is server-authenticated by default. Node and Go support opt-in mTLS
  (`--tls-client-ca`, with clients presenting `--tls-client-cert`/`--tls-client-key`);
  without it, envelope signatures are the client identity proof. Rust TLS is
  server-authenticated only.
- Servers bind loopback only; public/wildcard binds are refused.
- Rust QUIC is opt-in (`--features quic`): the default build compiles no
  quinn/ring and `quic://` fails closed. The feature build is an experimental,
  loopback-only Rust spike (quinn/rustls/ring); Node QUIC remains
  `NOT_IMPLEMENTED` and Go QUIC is a separate quic-go slice.
- Node and Go create Windows named pipes with a protected DACL for the current user and
  LOCAL SYSTEM, with Everyone/ANONYMOUS LOGON absent; the live DACL is read back and checked
  (`docs/pipe-acl-20261213.md`). Node applies it after `listen()`, so a short pre-DACL window
  remains. Rust keeps the process default DACL. Unix-socket permissions are filesystem
  permissions.
- Rust TLS uses rustls with the pure-Rust RustCrypto provider. It is test/P2-grade and is
  not a FIPS or audited-production claim.
- The boundary guard is a static source/metadata scan, not a sandbox or a runtime
  isolation proof.
- No production deployment, service unit, online revocation distribution or audited
  key-management path is provided.
