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

**Contact status (internal alpha): placeholder — no dedicated security email or public
reporting channel is configured yet.**
Until a real contact is assigned, report privately to the repository owner through the
private channel used for this project. A named security contact must be published before
any public release; this policy is a proposal until then.

- The repository is not public yet. Report privately to the repository owner through the
  private channel used for this project.
- Once the repository is published, use GitHub's private vulnerability reporting:
  **Security** tab → **Report a vulnerability**.
- A dedicated security email address is **not configured**; see the contact status above.
  It must be added before the public release.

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

## Known security limitations

These are documented limitations, not vulnerabilities by themselves:

- TLS is server-authenticated only; there is no client certificate/mTLS. Envelope
  signatures are the client identity proof.
- Servers bind loopback only; public/wildcard binds are refused.
- QUIC is `NOT_IMPLEMENTED` and `quic://` fails closed.
- The Windows named pipe keeps the process default DACL; explicit ACL hardening is future
  work. Unix-socket permissions are filesystem permissions.
- Rust TLS uses rustls with the pure-Rust RustCrypto provider. It is test/P2-grade and is
  not a FIPS or audited-production claim.
- The boundary guard is a static source/metadata scan, not a sandbox or a runtime
  isolation proof.
- No production deployment, service unit, online revocation distribution or audited
  key-management path is provided.
