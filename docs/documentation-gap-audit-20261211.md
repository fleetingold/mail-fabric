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

### Boundary guard status (implemented 2026-12-11)

The read-only guard is `conformance/bin/mf-boundary-check.mjs`; tests are
`conformance/test/mf-boundary-check.test.mjs`; CI is
`.github/workflows/core-boundary.yml`. It fails (`exit 1`) on:

```text
core importing @deepseek-ai/*, dsh-session-mail or cordis
core declaring those packages in package.json
core containing .session-mailbox / owner.json references
```

Scope is `impl/` + `conformance/` + `package.json` manifests. Exemptions are
exact-path only, with reasons, for the guard itself, its negative tests, and
the three realm boundary validators that match v1 artifact names to reject
them (they never read those paths). Every suppression is printed. Record:
`docs/m1-dogfood-boundary-20261211.md`.

## 2. Still not done

```text
name not selected; Missor tentative only
independent monorepo not created
v1 adapter not physically separated under adapters/
public release/push not approved
CI "core runs without DSH installed" is a runtime check, not automated
```

## 3. Not a documentation gap

The realm boundary validators may mention `.session-mailbox` / `owner.json` as
strings to reject them. That is intentional and not a core dependency; the
exact-path exemption list in `conformance/bin/mf-boundary-check.mjs` records
each case and reports it.

## 4. Next

```text
1. keep npm run boundary:check in CI; never add DSH imports/paths to core
2. keep old migration plan marked obsolete
3. do not rename or publish yet
4. do not execute the monorepo move without explicit owner approval
```
