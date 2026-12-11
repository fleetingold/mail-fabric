# L3 transport interop (P2 profile)

This is a P2 extension, not part of the frozen `mf/1.0.0` wire spec. The profile is
`docs/transport-v0.md`; the harness is `conformance/l3/run-l3.mjs`; results are in
`docs/transport-l3-round2-20261211.md`.

## What it runs

- Real transport servers: Node (`impl/node/src/main.mjs transport-serve`) and Go
  (`impl/go/bin/mf-broker.exe transport-serve`), over loopback TCP and (on Windows) a named
  pipe.
- A Node client and a Go client (`transport-send`) against both server implementations.
- Go server + Go client over a Unix domain socket (AF_UNIX; Go supports this on Windows 10
  1803+ as well as POSIX). Node's Unix-socket path is POSIX-only and is not run on this host.
- The Rust skeleton is checked for its explicit `NOT_IMPLEMENTED` status only; it does not
  participate in interop.
- QUIC/WSS/TLS are checked for fail-closed `NOT_IMPLEMENTED` behavior; no transport runs.

## Cases (52 total at commit `6b8bf81`)

| Group | Cases | Expectation |
|---|---|---|
| `status.node`, `status.go` | 2 | loopback + platform-local pipe/socket `IMPLEMENTED`; QUIC/WSS/TLS `NOT_IMPLEMENTED` + `skeleton` |
| `status.rust` | 1 | every binding `NOT_IMPLEMENTED` |
| Loopback (round-1 re-run) | 23 | hello, accepted/duplicate/rejected, Node/Go clients, spool, restart dedup, negative frames, cross-impl envelope |
| Named pipe (Node + Go servers) | 16 | Node/Go clients, accepted/duplicate, spool count, `E_VERSION`, restart dedup |
| Unix socket (Windows) | 2 | Go↔Go accepted/duplicate over AF_UNIX |
| Skeletons | 8 | `quic://`/`wss://` serve, `--tls` serve, `wss://` send → non-zero + `NOT_IMPLEMENTED` |

Ack and error frames are validated with the frozen schemas/semantics
(`spec.schemas`/`conformance/lib/semantics.mjs`), not by string comparison.

## Explicit non-claims

- QUIC, WSS and TLS are **NOT_IMPLEMENTED**; the harness only proves they fail closed.
- Node↔Go Unix-socket interop on Linux/WSL was **NOT_RUN** (WSL unavailable to this
  SYSTEM-account process); the Unix case on this host is Go↔Go.
- 1000 named-pipe connections are **NOT_IMPLEMENTED** (Windows caps one pipe name at 255
  instances); the 1000-connection case is loopback IPC only.
- Certificate/SAK chain, timestamp windows, ack/receipt state machines, policy and crash
  recovery are later slices.
- The harness is a P2 interop driver, not the independent D3-A black-box CLI required before
  a broader "conformance green" claim.

## Usage

```powershell
$env:PATH = 'C:\Program Files\Go\bin;' + $env:PATH
cd impl/go; go build -trimpath -o bin/mf-broker.exe ./cmd/mf-broker; cd ../..
cd impl/rust; cargo build --release; cd ../..
node conformance/l3/run-l3.mjs --json <evidence>/l3.json --junit <evidence>/l3-junit.xml
```

The run needs the Node and Go implementations available; a missing Go binary is a hard
error (not converted to PASS). Rust absence only removes the status case and is reported.
