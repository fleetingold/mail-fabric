# v1 → v2 importer skeleton (synthetic only)

- **Status**: P2 skeleton, not a migration cutover and not a production importer. M2
  (2026-12-11) moved the canonical code behind the `adapters/dsh-v1/` read-only boundary.
- **Design input**: `mingyee_framework@cfa1868eb`
  `docs/计划/Mail-Fabric-v2-P0-迁移与切换-20261211.md` (read-only). This skeleton implements
  only the synthetic staging shape; the P0 cutover/dual-run plan is unchanged.
- **Code**: `adapters/dsh-v1/adapter.mjs` (pure mapping, no filesystem/process access) and
  `adapters/dsh-v1/v1-import.mjs` (CLI); fixture: `adapters/dsh-v1/fixtures/v1-sample.jsonl`;
  tests: `adapters/dsh-v1/test/adapter-boundary.test.mjs` and the preserved
  `migrate/test/v1-import.test.mjs`. `migrate/v1-import.mjs` is a deprecated compatibility
  shim that delegates to the adapter; `migrate/fixtures/v1-sample.jsonl` is a byte-identical
  copy (asserted by the adapter test).
- **Safety**: reads only the explicit `--input` synthetic JSONL file. It never reads the
  Windows mailbox, role roster, `owner.json`, `.credentials.yaml`, DPAPI or any production
  path; the adapter source contains none of those live-artifact names (checked by
  `npm run boundary:check`). No network, no service, no push.
- **Output is unsigned staging**, not a wire-valid v2 envelope and not `mf/0` compliant.
  It deliberately has no signature/SAK certificate; signing is a later step after key
  custody/ADR-004 implementation.

## Synthetic v1 input

```json
{"v1_id":"msg-001","from":"owner","to":"main","subject":"hello",
 "body":"anchor: docs/a.md; commit abc1234","ts":"2026-12-01T10:00:00.000Z","realm":"win-a"}
```

Required: `v1_id`, `from`, `to`, `body`, `ts` (valid timestamp), `realm` (v2 realm grammar).
`subject` is optional and is carried into `ext`. The fixture has three synthetic records; no
real message content.

## Mapping (skeleton)

| v1 field | v2 staging field |
|---|---|
| `v1_id` | `target.from.id = legacy:v1:<id>`; `ext.v1_id`; deterministic staging id |
| `from` | `from.kind=legacy`, `from.key_id=legacy-import`; `ext.v1_from` |
| `to` | `to.kind=role`, `to.id=<to>`; same realm (D16-A: legacy never crosses a realm) |
| `body` | `body`, `body_type=text/plain` |
| `ts` | `issued_at`; `expires_at = issued_at + 30 d` (D14-A) |
| `subject` | `ext.v1_subject` |
| — | `headers.classification=legacy`; `expect=none`; `reply_to=null` |

Each staging record includes `stage:"v1-import"`, `signed:false`, and warnings. The `id` is a
staging id, not a UUIDv7; the record is not to be transmitted as a signed envelope.

## CLI

```powershell
npm run adapter:migrate:dry
node adapters/dsh-v1/v1-import.mjs --input adapters/dsh-v1/fixtures/v1-sample.jsonl --out <staging-dir>

# deprecated compatibility path, same behavior:
npm run migrate:dry
node migrate/v1-import.mjs --input migrate/fixtures/v1-sample.jsonl --out <staging-dir>
```

- `--dry-run` prints the manifest and writes nothing.
- Output: `staging.jsonl` (one staging record per line) and `manifest.json` with input SHA256,
  counts, warnings and parse errors.
- Malformed input lines are counted and reported; the command exits 2 if any are rejected.
  Usage/read/write errors exit 3; a clean run exits 0.
- No partial writes on parse error? The skeleton writes the valid records and counts the
  rejects; a production importer must use an all-or-nothing transaction and is out of scope.

## Verification

`npm run adapter:test` runs the 11 adapter-boundary tests (deterministic mapping, CLI/pure
parity, legacy byte-identical delegation, dry-run no-write, rejects/oversize, no live-artifact
tokens or environment/network access, and the guard's adapter scope). `npm test` also keeps
the three pre-M2 `migrate/test/v1-import.test.mjs` cases green, so the old synthetic-fixture
contract is unchanged. The fixture and outputs contain no real mailbox data and no keys.
