# Core dogfood plan — generic agents only

Status: **executed 2026-12-11 — PASS 35/35** (run `20261211T145946Z-cb04`, repo
`1a0fc9e`, isolated root, no DSH/mailbox/credential access). Evidence:
`C:\Users\USER\obs\evidence\mail-fabric\dogfood-20261211\20261211T145946Z-cb04\report.md`;
source of truth: `C:\Users\USER\.mail-fabric-dogfood\dogfood-20261211`. The M1 record is
`docs/m1-dogfood-boundary-20261211.md`.
Date: 2026-12-11.

## Purpose

Use the core in its own real message path before any DSH integration.

This is **not** a DSH mail test.

## Terms

An agent is a generic protocol endpoint:

```text
agent-a
agent-b
```

Each has:

```text
its own id
its own state/spool directory
its own CLI/client process
```

It does not need to be an LLM, a DSH session, or a mailbox role.

## Setup

```text
state root: ~/.mail-fabric-dogfood
broker:     one local core broker
clients:    two independent CLI/client processes
transport:  loopback IPC first
realm:      dogfood
```

No DSH process, `.session-mailbox`, `owner.json`, `cordis`, or DSH session id
is used.

## Cases

```text
1. agent-a -> agent-b: accepted
2. same message again: duplicate, no second journal entry
3. agent-b restart: spool still readable
4. broker restart: journal/dedup survive
5. ack observed by sender
6. malformed/tampered envelope: rejected
7. separate state: agent-a cannot consume agent-b's spool
```

## Success criteria

```text
all cases pass
no DSH dependency
no live mailbox read
state confined to the dogfood root
restart-safe
```

## Failure handling

```text
if the core needs DSH to pass -> boundary violation, stop
if live mailbox/credentials are needed -> stop
if only tests pass but CLI path fails -> dogfood not passed
```

## Relationship to v1

```text
v1 fixture: adapters/dsh-v1 tests only
core dogfood: never uses v1 fixture
```

## Evidence

Write to an evidence directory outside the repository:

```text
<evidence>/dogfood-20261211/
```

Record commands, exit codes, journal/spool hashes, and the isolated root path.
