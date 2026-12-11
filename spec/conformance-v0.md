# Conformance v0 (frozen release `mf/1.0.0`)

**Status**: Protocol v0 is frozen as **`mf/1.0.0`** (wire `mf/0`). The harness in this
repository is a **P1 bootstrap** (Node, zero dependencies): it executes L0 static lint and
L1 control checks and reports L2+ as `PENDING`. It is not a Broker compliance certificate,
and it is not yet the independent Go/Python harness required by D3-A.

## Tiers

| Tier | Name | v0 status | Evidence |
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

## Verification at the `mf/1.0.0` freeze

- L0 static: **135/135** checks pass.
- Unit tests: **16/16** pass.
- Node L1: **161 pass, 0 fail, 9 skipped, 0 unavailable**; the 9 skips are the explicit
  L2/bench `PENDING` scenarios.
- All implementations with `--allow-unavailable`: **161 pass, 0 fail, 11 skipped,
  2 unavailable** (Go and Rust). `UNAVAILABLE` is never converted to `PASS`.
- The run is reproducible; `scripts/freeze-evidence.ps1` writes the logs, JUnit XML,
  transcripts and `MANIFEST.md` to
  `%USERPROFILE%\.dsh\obs-local\evidence\mail-fabric-p1-20261211\freeze-mf-1.0.0`.
- Toolchains at freeze: Node 24.14.0 / npm 11.9.0; Go and Rust/cargo absent.
- **Not claimed**: L2 behavior, L3 interop, local realm, benchmark results, Windows client,
  or Go/Rust build success. Those remain P1 exit/P2 work.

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

## Freeze status and the D3-A harness gate

The protocol and vectors are frozen; that removes the **spec** hold, not the **implementation**
gates. A Broker compliance claim still requires:

1. all three implementations buildable in the same environment;
2. L2 behavior and L3 interop green on the frozen vectors;
3. an independent Go or Python black-box harness (D3-A). The current Node harness is a P1
   bootstrap only: using a Node implementation to define the protocol is explicitly not
   allowed. Porting/replacing the harness is a P2 gate, not a waiver.

D1/D4/D5/D6/D8/D10-dependent behavior remains intentionally absent from the P1 skeleton;
the frozen decisions are recorded in `docs/freeze-mf-1.0.0.md`.
