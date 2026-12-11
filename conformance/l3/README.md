# L3 transport interop (P2 profile)

This is a P2 extension, not part of the frozen `mf/1.0.0` wire spec. The profile is
`docs/transport-v0.md`; the harness is `conformance/l3/run-l3.mjs`.

## What it runs

- Real loopback transport servers: Node (`impl/node/src/main.mjs transport-serve`) and Go
  (`impl/go/bin/mf-broker.exe transport-serve`).
- A Node client and a Go client (`transport-send`) against both servers.
- The Rust skeleton is checked for its explicit `NOT_IMPLEMENTED` status only; it does not
  participate in interop.

## Cases

| Case | Expectation |
|---|---|
| `status.node`, `status.go` | `loopback-ipc=IMPLEMENTED`; unix/named-pipe/QUIC/WSS/TLS `NOT_IMPLEMENTED` |
| `status.rust` | every binding `NOT_IMPLEMENTED` |
| `<impl>-server.node-client.handshake` | hello negotiated at version `{0,0}`, `impl` matches |
| `<impl>-server.node-client.accepted` | ack `accepted`, `ack_for=envelope.id`, valid ack schema/semantics |
| `<impl>-server.node-client.duplicate` | same envelope → ack `duplicate`, no second spool record |
| `<impl>-server.go-client.accepted/duplicate` | same wire behavior driven by the Go client |
| `<impl>-server.tampered-signature.rejected` | ack `rejected`, code `E_SIGNATURE` |
| `<impl>-server.spool.count` | each accepted envelope appears exactly once in the journal |
| `<impl>-server.restart.dedup-persisted` | after a server restart, replay → `duplicate`; spool count unchanged |
| `<impl>-server.version-mismatch` | raw hello `{min:1,max:1}` → error frame `E_VERSION` |
| `<impl>-server.oversize-frame` | length `1 MiB + 1` → error frame `E_TOO_LARGE` |
| `<impl>-server.malformed-json` | non-JSON body → error frame `E_PROTO` |
| `cross-impl.same-envelope` | one signed envelope accepted by a fresh Node server and a fresh Go server |

Ack and error frames are validated with the frozen schemas/semantics
(`spec.schemas`/`conformance/lib/semantics.mjs`), not by string comparison.

## Explicit non-claims

- QUIC, WSS, TLS-on, Unix sockets and named pipes are **NOT_IMPLEMENTED**; the harness does
  not execute or time them.
- Certificate/SAK chain, timestamp windows, ack/receipt state machines, policy and crash
  recovery are later slices.
- The harness is a P2 interop driver, not the independent D3-A black-box CLI required
  before a broader "conformance green" claim.

## Usage

```powershell
$env:PATH = 'C:\Program Files\Go\bin;' + $env:PATH
cd impl/go; go build -trimpath -o bin/mf-broker.exe ./cmd/mf-broker; cd ../..
cd impl/rust; cargo build --release; cd ../..
node conformance/l3/run-l3.mjs --json <evidence>/l3.json --junit <evidence>/l3-junit.xml
```

The run needs the Node and Go implementations available; a missing Go binary is a hard
error (not converted to PASS). Rust absence only removes the status case and is reported.
