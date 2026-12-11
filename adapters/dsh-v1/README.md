# `adapters/dsh-v1` — read-only predecessor adapter

Status: M2, 2026-12-11. This adapter is the only place in the repository allowed
to know the DSH v1 synthetic input shape. It is **read-only**, **synthetic-only**
and **not a migration cutover**.

## Boundary contract

| Item | Value |
|---|---|
| Direction | v1 → Mail-Fabric staging only (read-only) |
| Input | one explicit synthetic JSONL file passed as `--input` |
| Output | unsigned staging records + manifest under the explicit `--out` directory |
| Dependencies | Node built-ins only (`node:crypto` in the mapping module; `node:fs`, `node:path`, `node:url` in the CLI) |
| DSH runtime | none — no `dsh-session-mail`, `@deepseek-ai/*`, `cordis` import |
| Live v1 state | never read: no `.session-mailbox`, `owner.json`, role registry, `.credentials.yaml`, DPAPI, key store or home-directory discovery |
| Network | none |
| Signing | none; output is not a wire-valid `mf/0` envelope |
| Core imports adapter | forbidden (checked by `npm run boundary:check`) |
| Adapter imports core | allowed (one-way dependency); this mapping needs no core code today |

The adapter is deliberately deletable: removing `adapters/dsh-v1/` does not
change `impl/`, `conformance/` or the frozen `spec/` tree. The deprecated
`migrate/v1-import.mjs` compatibility shim would stop working, which is an
expected legacy-tooling consequence, not a core break.

## Layout

```text
adapters/dsh-v1/
  adapter.mjs                        # pure mapping: no filesystem/process access
  v1-import.mjs                      # thin CLI: explicit --input / --out only
  fixtures/v1-sample.jsonl           # synthetic fixture (3 records, no real data)
  test/adapter-boundary.test.mjs     # read-only / compatibility / safety tests
  README.md
```

`adapter.mjs` imports only `node:crypto`. It receives already-read text and
returns deterministic staging records; it never opens a file, reads
`process.env`, starts a process or uses the network. `v1-import.mjs` is the only
file here with filesystem access, and it opens exactly two paths: the explicit
`--input` file and the explicit `--out` staging directory.

## Synthetic input

```json
{"v1_id":"msg-001","from":"owner","to":"main","subject":"hello",
 "body":"anchor: docs/a.md; commit abc1234","ts":"2026-12-01T10:00:00.000Z","realm":"win-a"}
```

Required: `v1_id`, `from`, `to`, `body`, `ts` (valid timestamp), `realm` (v2 realm
grammar). `subject` is optional and carried into `ext`. The mapping is the same
skeleton documented in `docs/migration-import-20261211.md`: unsigned staging,
`from.kind=legacy`, same realm only (D16-A), `expires_at = issued_at + 30 d`
(D14-A). Lines over 1 MiB, invalid JSON, non-objects and invalid fields are
counted as rejects rather than partially accepted as valid.

## CLI

```powershell
node adapters/dsh-v1/v1-import.mjs --input adapters/dsh-v1/fixtures/v1-sample.jsonl --dry-run
node adapters/dsh-v1/v1-import.mjs --input <synthetic.jsonl> --out <staging-dir>
```

Exit codes: `0` clean, `2` some input lines rejected, `3` usage/read/write error.
`--dry-run` prints the manifest and writes nothing. Output files:
`staging.jsonl` and `manifest.json` (input SHA256, counts, warnings, per-line
errors). `npm run adapter:migrate:dry` is the same dry run.

## Backward compatibility

`migrate/v1-import.mjs` is now a deprecated shim that delegates to this
adapter; `migrate/fixtures/v1-sample.jsonl` is kept as a byte-identical copy.
The pre-M2 CLI contract and its three synthetic importer tests are preserved, so
old commands keep working. The adapter test suite asserts byte-identical output
between the legacy path and the canonical adapter.

## Enforcement

- `npm run boundary:check` scans `adapters/dsh-v1/` and fails on any
  `.session-mailbox`, `owner.json`, `.credentials` or DPAPI reference. Core
  (`impl/`, `conformance/`) is also checked for imports that reach `adapters/`.
- `npm run adapter:test` checks the pure-module/no-environment/no-network
  property, deterministic mapping, rejection behavior, fixture parity, legacy
  compatibility and the guard's adapter scope.
- `npm test` includes the adapter tests; the M2 record is
  `docs/m2-adapter-boundary-20261211.md`.

These are static source/contract checks. They do not prove runtime isolation,
and an operator can still pass any file to `--input`; the guarantee is that the
adapter has no code path that discovers or opens live DSH state on its own.
