# Open-source readiness plan — mail-fabric / Missor

Status: internal plan, not public.
Date: 2026-12-11.

## 1. Positioning (locked)

Tagline:

> **Cross-platform message fabric for agents.**

This line is approved and independent of the final product name.

The product is:

```text
agent/session message sending, delivery and routing
across platforms, processes and networks
```

It is **not**:

```text
an email system
an MTA
a DSH plugin
a .session-mailbox implementation
```

## 2. Name status

- **Missor** is a tentative working name, not final.
- Public name must pass npm / GitHub / domain / trademark checks.
- Not-selected candidates and reasons are recorded in
  `docs/naming-decision-20261211.md`.
- The tagline is fixed; the name can change without changing positioning.

## 3. Repository strategy

Target: an **independent monorepo**, not `dsh-custom-plugins`.

```text
independent repo: missor (tentative)
  packages/{protocol,core,cli}/
  adapters/{dsh-v1,dsh-v2,mcp,http}/   # adapters added as needed
  impl/{go,rust}/
  spec/
  conformance/
  bench/
  docs/
```

Detailed target: `docs/repository-strategy-20261211.md`.

Reasons:

- public project should not be defined by DSH;
- DSH integration is an optional adapter;
- v1 `dsh-session-mail` is the predecessor and migration source, not the
  repository identity;
- many adapters benefit from one protocol/conformance/CI.

Do **not** move the core into `dsh-custom-plugins` unless the project is
deliberately kept private to the DSH ecosystem.

Do **not** execute the monorepo move without an explicit owner decision. M1 core
dogfood and the automated boundary guard passed on 2026-12-11; that does not by
itself authorize a rename or layout change.

## 4. Core / adapter boundary

Binding rules are in `docs/architecture-boundary-20261211.md`:

```text
core/ must not import DSH packages
core/ must not read .session-mailbox / owner.json / cordis
core/ must run standalone
DSH-specific code lives only in adapters/
v1 is a migration source, not the core model
```

The open-source core must be useful to non-DSH agent runtimes.

## 5. Maturity phases

### M0 — Boundary and spec

Status: complete for `mf/1.0.0`; automated boundary guard added 2026-12-11 (M1).

Deliverables:

```text
protocol spec mf/1.0.0
conformance suite
core/adapter boundary
threat model
migration design
```

Exit:

```text
core has no DSH dependency
spec and vectors are reproducible
```

### M1 — Generic core dogfood

Status: **complete 2026-12-11** — dogfood PASS 35/35
(`20261211T145946Z-cb04`, repo `1a0fc9e`) and `npm run boundary:check` green.
No DSH, Windows mailbox or credential dependency; record:
`docs/m1-dogfood-boundary-20261211.md`.

Deliverables:

```text
standalone broker/CLI
two generic agents exchange messages
ack / duplicate / restart recovery
isolated state directory
```

Exit:

```text
dogfood runs without DSH, Windows mailbox or credentials
no production dependency
```

### M2 — DSH v1 migration adapter

Deliverables:

```text
optional adapters/dsh-v1
read-only fixture importer
shadow/dry-run
migration report
```

Exit:

```text
v1 data can be imported without modifying v1
DSH-specific code is not in core
```

### M3 — Open-source hygiene

Deliverables:

```text
README with tagline and scope
LICENSE
SECURITY.md
CONTRIBUTING.md
CODE_OF_CONDUCT.md
issue/PR templates
CI: tests, conformance, dependency/secret checks
no secrets, credentials or private paths in tree
name/domain/trademark checks
```

Exit:

```text
clean-room clone builds and tests
no private data in repository or history
license and security policy reviewed
```

### M4 — Public beta

Deliverables:

```text
public repository
release notes
protocol versioning policy
migration guide from dsh-session-mail v1
known limitations
```

Exit:

```text
external user can run core without DSH
security disclosure path works
```

### M5 — 1.0

Deliverables:

```text
stable protocol
compatibility policy
performance/resource report
migration rehearsal
```

## 6. Public-release gates

Do not publish until all are true:

```text
1. core runs standalone; DSH adapter absent is OK
2. no DSH package imports in core
3. v1 migration fixture passes; no live mailbox dependency
4. security review: trust, replay, key handling, file permissions
5. no secrets/credentials/private paths in tree or history
6. license chosen and reviewed
7. name, domain, npm scope, trademark checked
8. README tagline and scope accurate
9. CI reproducible from clean clone
10. owner explicitly approves public release
```

## 7. Public README outline

```text
Missor (tentative)
Cross-platform message fabric for agents.

What it is
What it is not
Quick start (standalone)
Protocol
Conformance
Security
Migration from dsh-session-mail v1
Status and limitations
License
```

The README must not describe the project as a DSH plugin.

## 8. Licensing

Proposed: MIT, consistent with `dsh-session-mail` v1.

Before public release:

```text
confirm MIT is acceptable
include attribution for v1-derived fixtures/specs
check third-party dependency licenses
```

## 9. Security and privacy

Before public:

```text
threat model published
no private mailbox samples
no real credentials or tokens
test keys clearly marked test-only
responsible disclosure contact
```

## 10. Migration positioning

```text
dsh-session-mail v1 = predecessor
mail-fabric / Missor = successor
v1 users are not forced to migrate
adapter is optional
```

Migration support is part of maturity, not a reason to make core DSH-specific.

## 11. Current non-actions

```text
no rename yet
no monorepo migration
no public release
no push
no production use
```

## 12. Next actions

```text
1. finish generic core dogfood
2. keep DSH/v1 out of core
3. collect evidence for M1
4. only then run availability-first naming checks
5. prepare M3 hygiene, not before
```
