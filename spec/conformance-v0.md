# Conformance v0 (P1 skeleton)

**Status**: P1 harness; protocol is `mf/0-draft.1`, **not frozen**. The harness exists to
make the skeleton testable, not to certify a Broker.

## Tiers

| Tier | Name | P1 status | Evidence |
|---|---|---|---|
| L0 | static spec lint | required | schemas, vectors, error table, canonicalization, address/dedup reference model |
| L1 | control conformance | required per buildable impl | manifest, hello, error shape, malformed JSON, boundary guard, clean shutdown |
| L2 | behavior | **pending** | signature chain, ack/receipt state machine, dedup persistence, crash recovery |
| L3 | interop | **pending** | Rust↔Go↔Node × QUIC/WSS |
| L4 | chaos/bench | **pending** | network/crash/quota/performance |

L2+ MUST be reported as `PENDING`, not `PASS`. A report that silently skips a tier is
non-conforming.

## Result states

| State | Meaning |
|---|---|
| `PASS` | the check executed and met its expectation |
| `FAIL` | the check executed and did not meet its expectation |
| `SKIP` / `PENDING` | behavior/bench scenario not implemented in P1; explicitly counted |
| `UNAVAILABLE` | the implementation could not be launched (binary not built, toolchain missing); never counted as PASS |

`run --allow-unavailable` may turn an otherwise-complete report green when a toolchain is
absent, but the report still lists each unavailable implementation with its reason. A
strict run (`--impl <id>` without the flag) fails if that implementation is unavailable.

## How to run

```powershell
node conformance/bin/mf-conformance.mjs lint
node conformance/bin/mf-conformance.mjs run --impl node
node conformance/bin/mf-conformance.mjs run --impl all --allow-unavailable
node conformance/bin/mf-conformance.mjs list
```

Options: `--spec <dir>`, `--json <file>`, `--junit <file>`, `--evidence <dir>`,
`--timeout <ms>` (default 5000).

## P1 result (skeleton commit)

- L0 static: 135/135 checks pass.
- Node L1: all executed checks pass; 9 pending (behavior/bench) + no unavailable.
- Go/Rust: source/build skeletons present, `UNAVAILABLE` because only Node is installed
  on this machine. They are not claimed as PASS.
- The run is reproducible; `scripts/p1-evidence.ps1` writes the logs, JUnit XML and
  transcript to an external evidence directory.

## Implementation contract

Each `impl/<id>/mf-impl.json` declares:

```json
{
  "id": "node",
  "language": "node",
  "protocol": "mf/0",
  "status": "skeleton",
  "cwd": "impl/node",
  "run": ["node", "src/main.mjs", "conformance"],
  "build": null,
  "toolchain": { "command": "node", "version_args": ["--version"] },
  "capabilities": ["boundary-guard"]
}
```

- `run` is launched with `cwd`; `run[0]` is either a PATH command (Node) or a built binary
  path (Go/Rust).
- A missing binary → `UNAVAILABLE`, not fail (unless strict). A missing toolchain is not a
  green result.
- The control channel is test-only (`spec/control-v0.md`); it is not the production local
  API and must not be exposed.

## Evidence

- JUnit XML: one `<testcase>` per check; pending/unavailable are `<skipped>` with a
  reason.
- JSON report: counts, cases, transcripts, unavailability reasons, start/finish time.
- Transcript: send/receive/stderr lines. Inputs are synthetic; no credentials, no real
  mailbox bodies.
- Evidence is stored outside the repository (`%USERPROFILE%\.dsh\obs-local\evidence\...`);
  the repository only records paths/hashes in `docs/p1-status.md`.

## Freeze hold

The P0 design was delivered in `mingyee_framework@cfa1868eb`, but owner D1–D18 review is
pending. This harness MUST NOT be used to claim `mf/0` compliance until:
1. the protocol and vectors are frozen;
2. all three implementations are buildable in the same environment;
3. L2 behavior and L3 interop are green.

D1/D4/D5/D6/D8/D10-dependent behavior is intentionally absent from P1.
