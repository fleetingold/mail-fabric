# Documentation gap audit — 2026-12-11

Purpose: record decisions and boundaries that were discussed but not fully
captured in earlier docs.

## 1. Newly recorded

### Core dogfood definition

Recorded in `docs/dogfood-plan-20261211.md`:

```text
two generic protocol endpoints (agent-a / agent-b)
one local broker
separate state/spool
ack / duplicate / restart / tamper / isolation cases
no DSH, no live mailbox, no credentials
```

Earlier wording that put a v1 fixture in core dogfood is obsolete.

### Two generic agents

An agent here is a protocol endpoint/client process, not necessarily an LLM and
not a DSH session. Each has its own id and state directory.

### Old migration plan is obsolete

The earlier plan to:

```text
git subtree into dsh-custom-plugins
rename package to @fleetingold/missor
repository.directory: missor
```

is not the current plan. Current target is an independent monorepo
(`docs/repository-strategy-20261211.md`), and the move is deferred until after
core dogfood.

### Independent monorepo target

Recorded in `docs/repository-strategy-20261211.md`:

```text
independent repo
packages/{protocol,core,cli}
adapters/{dsh-v1,dsh-v2,mcp,http}
impl/{go,rust}
pnpm-workspace + go.work + Cargo workspace
```

Not `dsh-custom-plugins`.

### Push / publication gate

Current policy:

```text
no non-master branch push
no push before M4/open-source gate
master push only via owner-designated push session
no production use
```

This is a project policy; it was previously only in the working agreement.

### Consolidated status and limits

The per-phase reports exist, but there was no single entry point. Current status:

```text
Protocol mf/1.0.0 frozen
Node/Go/Rust core transport slices
WSS/TLS/ws/wss
WSL unix interop PASS
QUIC NOT_IMPLEMENTED
Rust named pipe/unix NOT_IMPLEMENTED
Rust 1MB TLS/ws/wss NOT_MEASURED
Unix 1000 NOT_RUN
mTLS NOT_IMPLEMENTED
sender outbox/receipts: Node/Go present, Rust not
```

Default recommendation from the measured non-lab matrix:

```text
Go server; Node reference/interop client
Rust is a high-throughput candidate with higher ack/RSS
```

### Package metadata leak (fixed)

`package.json` still described the package as "DSH Mail Fabric v2". That
contradicts the core/adapter boundary. It has been changed to a generic
description; the package name remains the internal `mail-fabric` for now.

### Boundary guard status

The boundary is documented and some guard code already exists, but CI does not
yet fail on:

```text
core importing DSH packages
core reading .session-mailbox / owner.json
core requiring DSH
```

This remains an open M1/M3 task, not a completed claim.

## 2. Still not done

```text
core generic dogfood has not been executed
CI boundary guards not automated
name not selected; Missor tentative only
independent monorepo not created
v1 adapter not physically separated under adapters/
public release/push not approved
```

## 3. Not a documentation gap

The `boundary` guard code may mention `.session-mailbox` / `owner.json` as
strings to reject them. That is intentional and not a core dependency.

## 4. Next

```text
1. run core dogfood per docs/dogfood-plan-20261211.md
2. add automated boundary checks
3. keep old migration plan marked obsolete
4. do not rename or publish yet
```
