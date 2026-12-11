# Architecture boundary — core vs DSH adapter

Status: binding for the current `mail-fabric` codebase.
Date: 2026-12-11

## 1. What the core is

The core is:

> message sending, delivery and routing between agents/sessions across platforms and networks.

It is **not**:

- an email system
- an MTA
- a DSH plugin
- a `.session-mailbox` implementation
- a role/owner file format for DSH

## 2. Package boundary

```text
core/                 # protocol, envelope, broker, transport, realms, roles
  no DSH imports
  no .session-mailbox paths
  no owner.json
  no cordis
  no @deepseek-ai/* dependency

adapters/dsh-v1/      # predecessor bridge only
  v1 fixture importer
  optional compatibility tests
  never imported by core

adapters/dsh-v2/      # future DSH integration only
  thin plugin/CLI wrapper over core
```

The core must run standalone:

```text
mail-fabric broker ...
mail-fabric send ...
mail-fabric recv ...
```

No DSH process, profile, mailbox or credential is required.

## 3. Hard rules

1. `core/` must not import `dsh-session-mail`, `@deepseek-ai/*`, `cordis`, or any DSH type.
2. `core/` must not reference `.session-mailbox`, `owner.json`, role inboxes, or DSH session IDs.
3. DSH-specific file formats live only under `adapters/dsh-v1/`.
4. v1 is a **migration source**, not the core model.
5. The core protocol must be defined by language-neutral spec/vectors, not by DSH behavior.
6. Dogfood of the core must use generic agents, not the live DSH mailbox.
7. Any DSH integration is a separate adapter/package and can be deleted without breaking core.

## 4. CI guards to add

```text
grep core/ for dsh, cordis, session-mailbox, owner.json
grep core/ package.json for @deepseek-ai/*
test core without DSH installed
test adapters/dsh-v1 with fixtures only
```

## 5. Naming

`mail-fabric` is an internal codename.  
The formal name is not chosen yet.  
The core name must not contain `dsh`.

## 6. Current correction

The earlier dogfood task mentioned a v1 fixture. That is moved out of core dogfood:

```text
core dogfood: generic agents only
v1 fixture: adapters/dsh-v1 tests only
```
