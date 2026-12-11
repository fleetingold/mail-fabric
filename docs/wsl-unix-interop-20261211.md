# WSL/Linux Node↔Go AF_UNIX interop (2026-12-11, P2)

**Status: PASS.** A real Node↔Go AF_UNIX interop run in WSL Ubuntu 24.04 passed **67/67
checks** in both directions: Go server ← Node client and Node server ← Go client, each with
`ack.state=accepted` on the first send, `ack.state=duplicate` on an identical resend, and
exactly one journal record per direction. This supersedes the earlier `NOT_RUN` statement
for Linux/WSL Unix-socket interop; the Windows `L3` result (120/120 at the L3 close-out,
162/162 after round 3, with Windows Unix as Go↔Go) is unchanged. A follow-up bench adds the
WSL/Linux Unix-socket rows to the transport
matrix at 1/100 connections and 1 KB/64 KB (1000 NOT_RUN, Node client constant):
`docs/wsl-unix-bench-20261211.md` and `bench/reports/20261211-transport-wsl-unix.md`.

- **Branch/worktree**: `test/wsl-unix-interop` in
  `C:\Users\USER\source\repos\mail-fabric-wsl-interop`; parent `24afc59` (main tree untouched).
  The only implementation change is the Go `transport-status` note for the Unix row; the
  test-only script is `scripts/wsl-unix-interop/`.
- **Frozen spec**: `mf/1.0.0` (wire `mf/0`); `verify:freeze` is 20/20 artifacts, manifest
  `2ee04aec1ebf9e6a37281b2d113548773af279a54546708f1bbbb7a7b4a851f0`.
- **Evidence**:
  `C:\Users\USER\.dsh\obs-local\evidence\mf-wsl-unix-20261211\worktree-run\run-20261211T081526Z-799010\`
  (`summary.json`, `summary.log`, `raw/run.log`, all client/server/status/socket files,
  `raw/sha256.txt`).
- **Boundaries**: no production, no push, no port 3080, no TCP listener, no Windows
  mailbox/role/`.credentials.yaml`/key-store access. Synthetic ephemeral Ed25519 RIK/SAK
  keys only.

## Why this needed a desktop session

The DSH process runs as `nt authority\system`, and `wsl.exe` refuses that account with
`WSL_E_LOCAL_SYSTEM_NOT_SUPPORTED`. The run therefore used the established USER-interactive
path: a temporary scheduled task with `Principal=USER`, `LogonType=Interactive` ran
`pwsh` in console session 1, and that script called `wsl.exe -d Ubuntu`. The task was
unregistered after the run. The Ubuntu distro was already running; the run did not call
`wsl --shutdown`, did not restart a service, and did not touch the production stack.

## Environment

| Item | Value |
|---|---|
| Host | WSL2 Ubuntu 24.04 LTS (Noble), kernel `6.18.33.2-microsoft-standard-WSL2`, x86_64 |
| WSL user | `uid=0(root)` (distro default) |
| libc | glibc 2.39 |
| Linux Node | `v24.21.0` at `/home/fleetingold/.local/node-v24.21.0/bin/node` (pre-existing; not installed by this run) |
| Go binary | Go 1.27.5 (`windows/amd64`) cross-compiled with `GOOS=linux GOARCH=amd64 CGO_ENABLED=0`; ELF 64-bit static; version `0.1.0-p1`; SHA256 `5b5429ec7823d740d2af58d629a8ab8199f944bf85d455cf2d33e923d320eef4` |
| Go toolchain inside WSL | not installed; the test executed the cross-compiled Linux binary |
| Repo code | branch `test/wsl-unix-interop` (parent `24afc59`); sources from the worktree at `/mnt/c/.../mail-fabric-wsl-interop` |

No language-level shortcuts were used for the transport: the same frozen 4-byte
big-endian length frame, `hello`/version handshake, envelope admission, ack frames and
one-fsync journal as the Windows L3 cases. Only the byte stream is AF_UNIX.

## What was exercised

Fixtures were generated on Linux with the repo's test-only helpers
(`conformance/l3/fixtures.mjs`): a pinned RIK `rik-wsl-a-20261211`, a SAK certificate, a
trust file for realm `wsl-a`, and two signed envelopes addressed to server realm `wsl-b`.
The trust file and both envelope files were written under the `/tmp` test root; each case
used its own server state directory.

| Case | Server | Client | First send | Identical resend | Journal | Spool |
|---|---|---|---|---|---|---|
| A | Go (`impl/go`) | Node (`impl/node`) | `accepted` (`by.broker=mf-go`) | `duplicate` | 1 line | 1 item via Node and via Go |
| B | Node (`impl/node`) | Go (`impl/go`) | `accepted` (`by.broker=mf-node`) | `duplicate` | 1 line | 1 item via Node and via Go |

Concrete frames from the run:

- Case A envelope `76d21fb9-c809-7bdc-bfe8-4f520b8f0baf`: server hello `impl=go`,
  `realm=wsl-b`, capabilities include `cert-chain`; accepted at `2026-12-11T08:15:28.960Z`;
  duplicate at `08:15:29.725Z`; `ack_for` matches the envelope id; `by.realm=wsl-b`.
- Case B envelope `548fb48b-0225-7fd2-83a1-0e19eb40f900`: server hello `impl=node`; accepted
  at `08:15:31.921Z`; duplicate at `08:15:32.077Z`; `by.broker=mf-node`.
- Both servers printed `MF_TRANSPORT_READY` with `binding=unix-socket` and an endpoint under
  `/tmp/mf-unix-interop-20261211T081526Z-799010/`; `stat` reported each socket path as
  `socket 755 root:root`.
- Linux Node `transport-status`: `protocol=mf/0`, `impl=node`, `platform=linux`,
  `unix-socket=IMPLEMENTED`; `named-pipe=NOT_IMPLEMENTED` (platform-aware).
- Go `transport-status`: `protocol=mf/0`, `impl=go`, `platform=linux`,
  `unix-socket=IMPLEMENTED`.
- `summary.json`: **67 pass / 0 fail / ok=true**; both directions accepted and duplicate.

This is an interop test, not a benchmark: it claims no throughput or latency number. The
Unix-socket bench was run separately at 1/100 connections and 1 KB/64 KB (1000 NOT_RUN,
Node client constant); see `docs/wsl-unix-bench-20261211.md` and
`bench/reports/20261211-transport-wsl-unix.md`.

## How to re-run

```powershell
# 1. Build a Linux Go binary on the Windows Go host.
cd C:\Users\USER\source\repos\mail-fabric-wsl-interop\impl\go
$env:GOOS = 'linux'; $env:GOARCH = 'amd64'; $env:CGO_ENABLED = '0'
go build -trimpath -buildvcs=false -o <out>\mf-broker ./cmd/mf-broker

# 2. From the logged-on USER session (SYSTEM cannot use WSL), inside WSL:
wsl.exe -d Ubuntu -e bash -lc "bash '/mnt/c/Users/USER/source/repos/mail-fabric-wsl-interop/scripts/wsl-unix-interop/run.sh' --node '/home/fleetingold/.local/node-v24.21.0/bin/node' --go '/mnt/c/<out>/mf-broker' --evidence '/mnt/c/<evidence>'"
```

The runner writes `/tmp/mf-unix-interop-<stamp>/` (sockets, journals, client output) and,
with `--evidence`, copies the raw files to `<evidence>/run-<stamp>/`. Exit code 0 requires
all 67 checks; `summary.json` and `summary.log` are written next to the raw copy.

## Verification

| Check | Result |
|---|---|
| WSL interop, final worktree run | **67/67 pass, 0 fail** (`summary.json`) |
| Go `gofmt -l .` | clean |
| Go `go vet ./...` | exit 0 |
| Go `go test ./...` (Windows/amd64) | all packages pass |
| `verify:freeze` | 20/20 artifacts; manifest `2ee04aec…` |
| Working tree at test time | docs/script worktree on `test/wsl-unix-interop`; no production change |

## Limits and non-claims

- This proves the valid envelope/chain path and duplicate handling over AF_UNIX. Negative
  cert/SAK, replay, crash-recovery and outbox cases remain covered by the Windows L3 suite;
  they were not re-run here.
- No native `go build`/`go test` ran inside WSL (Go is not installed there); the tested
  Linux artifact is the cross-compiled binary above.
- The Linux Node binary is the pre-existing Node `v24.21.0` under
  `/home/fleetingold/.local`; the run did not install packages or change that service.
- WSL was reached through a USER-interactive scheduled task because the DSH process is
  SYSTEM. This is a test-access workaround, not a change to the broker's security model;
  the boundary guard's live `statfs`/ACL validation is still P3.
- No peer/topic/role policy, online revocation, TLS/QUIC/WSS, production binding decision or
  Rust transport is claimed.
- The first harness iteration reported 65/67 because it re-`stat`ed the socket path after
  the server had closed and removed it; the socket checks now use the `stat` captured while
  each server was listening. That failed run is preserved under
  `...\mf-wsl-unix-20261211\run-20261211T081233Z-793268\`; the final run above is
  authoritative.
