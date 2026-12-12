# Adapter authoring guide

Status: M4.2 first slice, 2026-12-12. Applies to optional runtime-specific
adapters under `adapters/`; the canonical example is
[`dsh-v1/`](./dsh-v1/).

Adapters are **optional, read-only staging bridges**. They are not part of the
core, are not required to run the broker or CLI, and must not turn the core into
a plugin for another runtime.

## Hard boundary

| Rule | Requirement |
|---|---|
| Direction | Source runtime → Mail-Fabric staging only. No write-back, no cutover. |
| Input | One explicit file path passed as `--input`; never discovered from a home directory, environment variable, registry or running process. |
| Output | Explicit `--out` directory (or nothing for `--dry-run`). |
| Live state | Never read `.session-mailbox`, `owner.json`, role rosters, `.credentials.yaml`, DPAPI, key stores, service state or production mailbox files. |
| Credentials | Never read or request credentials, tokens, private keys or cookies; adapters do not authenticate to the source runtime. |
| Network | None. No sockets, HTTP clients, discovery protocols or broker connections. |
| Process | None. No child processes, shells or service control. |
| Signing | None. Staging records are not wire-valid `mf/0` envelopes; signing belongs to the core/identity path. |
| Dependencies | Language/runtime built-ins only unless the owner approves a dependency under `SECURITY.md`. |
| Core imports | Core must not import an adapter. The one-way adapter → core direction is allowed. |
| Test data | Synthetic fixtures only; strip or synthesize any real identifier, path, message body or timestamp before committing. |

These are static/structural rules: an operator can still pass a real file to
`--input`. The guarantee is that the adapter has no code path that discovers or
opens live runtime state on its own, and that data is treated as untrusted never
executed content.

## Layout recipe

```text
adapters/<name>/
  README.md                     # contract, usage, limits
  adapter.mjs                   # pure mapping: no fs/process/env/network
  <name>-import.mjs             # CLI: explicit --input / --out only
  fixtures/<name>-sample.jsonl  # synthetic input
  test/adapter-boundary.test.mjs
```

- Keep the pure mapping module importable and side-effect free; return
  deterministic staging records.
- Put all filesystem access in the CLI and open exactly two explicit paths
  (`--input`, `--out`).
- Reject malformed/oversized lines with counted errors; never partially accept
  an invalid record.
- `--dry-run` prints the manifest and writes nothing.
- Exit codes: `0` clean, `2` some input lines rejected, `3` usage/read/write
  error. Keep them stable.
- Document the mapping and its non-goals in the adapter README.
- Do not add the adapter to the root `package.json` workspaces or to a core
  `dependencies` block.

## Enforcement and tests

```powershell
npm run boundary:check   # core→adapter imports, forbidden DSH imports, live-state references
npm run adapter:test     # read-only behavior, deterministic mapping, CLI contract
npm test                 # unit tests incl. adapter and hygiene tests
npm run hygiene:check    # credentials, sensitive filenames, private paths
```

`npm run boundary:check` scans `adapters/` for live-state names and forbidden
DSH imports, and scans core for imports that reach `adapters/`. Adapter tests
should assert:

1. the pure module has no filesystem/process/environment/network access;
2. mapping output is deterministic and idempotent for a synthetic fixture;
3. invalid input is counted and not partially accepted;
4. `--dry-run` writes nothing; explicit `--input`/`--out` are the only opened
   paths;
5. the adapter stays optional: removing it does not break core tests.

Exact-path exemptions in the guard are for tests that must contain a denied name
fixture; they are reported on every run and are never directory-wide.

## Checklist before adding an adapter

- [ ] The integration cannot be expressed as a core transport or CLI feature.
- [ ] The source input is a documented, synthetic or owner-approved file format.
- [ ] The adapter can be deleted without changing `spec/`, core behavior or
      conformance counts.
- [ ] No live mailbox/role/credential/key-store access, no network and no
      process execution.
- [ ] Boundary guard, adapter tests and hygiene pass.
- [ ] The adapter README states direction, input/output, non-goals and limits.

## Current example

`adapters/dsh-v1/` maps a synthetic DSH v1 JSONL export to unsigned staging
records. It is read-only, has no DSH runtime import, never reads the live v1
mailbox and does not sign envelopes. See
[`dsh-v1/README.md`](./dsh-v1/README.md) and
[`docs/m2-adapter-boundary-20261211.md`](../docs/m2-adapter-boundary-20261211.md).
