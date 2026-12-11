# Contributing to mail-fabric

Thanks for taking the time to contribute. `mail-fabric` is a pre-release message fabric
for agent/session messaging; the protocol is frozen as `mf/1.0.0` and the implementations
are an early P2 skeleton. Read the project boundary in [`README.md`](README.md) first.

## Scope

Accepted work:

- the frozen protocol and its reproducible vectors (through a new owner-approved release);
- the conformance harness and language-neutral tests;
- the Node, Go and Rust implementations;
- local transports, delivery state and crash recovery;
- read-only adapters and migration tooling that never touch live state;
- documentation, tooling and CI.

Not accepted:

- email-system, SMTP/IMAP or MTA features — this is not an email system;
- DSH-specific code in the core; DSH integrations belong in `adapters/`;
- anything that requires reading a live `.session-mailbox`, `owner.json`,
  `.credentials.yaml`, DPAPI store or key store;
- production deployment recipes or service units;
- weakening the boundary guard, the read-only adapter guarantee or the frozen spec.

## Development setup

Prerequisites:

- Node.js >= 20 (the JavaScript/Node path has no npm runtime dependencies);
- Go 1.22+ for the Go implementation;
- a Rust toolchain for the Rust implementation;
- git.

There is no `npm install` step for the Node path. Run the checks from the repository root.

| Command | Purpose |
|---|---|
| `npm run verify:freeze` | Spec tree matches the `mf/1.0.0` manifest |
| `npm run lint:spec` | L0 static spec lint (135/135) |
| `npm run boundary:check` | Core/adapter boundary guard |
| `npm run boundary:test` | Boundary-guard counterexample tests |
| `npm run adapter:test` | Read-only adapter boundary tests |
| `npm test` | Node unit tests, guard and hygiene tests |
| `npm run conformance:node` | Node L1 conformance |
| `npm run conformance:all` | Strict L1 for Node + Go + Rust (build the two binaries first) |
| `npm run conformance:l2` | Shared L2 slice |
| `npm run conformance:l3` | Transport/security/state-machine matrix |
| `npm run hygiene:check` | OSS hygiene: secrets, sensitive filenames, private paths, name report |
| `npm run hygiene:test` | Hygiene-checker tests |

Go and Rust tests:

```powershell
cd packages/core/impl/go; go test ./...; cd ../../..
cd packages/core/impl/rust; cargo test; cd ../../..
```

## Workflow

- One task per branch and, when convenient, per worktree. Keep pull requests small and
  reviewable.
- Use English, semantic commit subjects: `feat:`, `fix:`, `docs:`, `test:`, `chore:`.
- Do not rewrite pushed history and do not force-push shared branches.
- Add a negative test for every behavior fix where a failure mode is testable.
- Update `README.md`, the relevant `docs/` record and the freeze manifest when a change
  affects them. Do not edit `spec/` in place: protocol changes need a new release.
- Do not commit generated evidence, test certificates, private keys, mailbox samples,
  credentials or absolute local paths.

## Tests and CI

CI runs on every push and pull request:

- **hygiene** — `npm run hygiene:check` and `npm run hygiene:test`;
- **boundary** — `verify:freeze`, `lint:spec`, `boundary:check`, `boundary:test`,
  `adapter:test`;
- **node** — `npm test`, `conformance:node` (Node 20 and 24);
- **go** — `go vet`, `go test ./...`, `go build` in `packages/core/impl/go`;
- **rust** — `cargo test --locked`, `cargo build --release --locked` in
  `packages/core/impl/rust`.

A pull request is ready when all required checks pass locally and in CI. If a check is
environment-specific (for example a Windows-only named-pipe test), say so in the pull
request instead of deleting or skipping the test.

## Boundary rules

These are binding and are enforced by `npm run boundary:check` and review:

- `packages/core/` must not import `@deepseek-ai/*`, `dsh-session-mail` or `cordis`, and
  must not import from `adapters/`.
- Core must not read `.session-mailbox`, `owner.json`, role rosters or credentials.
- DSH/v1-specific code belongs only under `adapters/`, and the adapter stays read-only:
  explicit synthetic input, no live mailbox discovery.
- A boundary exemption is an exact path + rule + reason, never a directory-wide waiver.
  Do not add one without maintainer approval.
- No secret, token, private key, real personal path or live evidence path may enter the
  repository. `npm run hygiene:check` fails on credential material and sensitive
  filenames; it reports (and does not yet fail on) historical private-path references in
  `docs/` and frozen fixtures. Do not add new ones.

## Pull requests

Use the pull request template. In particular:

- describe the problem and the change, and link the issue if there is one;
- list the commands you ran and their results;
- call out protocol, boundary, security or compatibility impact;
- confirm that no live mailbox, credential or production system was accessed;
- confirm the contribution is offered under the MIT license (inbound = outbound).

## Review and merge

Maintainers review for scope, tests, boundary and security. Expect direct, technical
feedback. No response-time guarantee is offered while the project is pre-release.
Maintainers may close changes that are out of scope or unsafe rather than iterate
indefinitely.

## Security

Do not report security issues in a public issue or pull request. Follow
[`SECURITY.md`](SECURITY.md).

## Community

This project follows [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md). Report conduct issues
privately to the maintainers.

## License

By contributing, you agree that your contribution is licensed under the MIT License, the
same as this project. No CLA or DCO sign-off is required.
