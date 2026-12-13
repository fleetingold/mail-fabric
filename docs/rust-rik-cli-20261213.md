# Rust RIK offline grant/revoke bundle CLI (2026-12-13)

Status: **WIP scaffold** (this commit). Base master `44a3004`, branch
`feat/rust-rik-cli`, worktree `..\mail-fabric-rik-cli`. Not pushed.

Scope: a Rust-only, offline management CLI for the receiver-confirmed
`peer-grants.json` store. It exports and imports a JSON/JCS bundle of
RIK-signed grant/revoke records. No mf/0 wire announcement, no `policy/1`
change, no protocol/spec change. It never reads mailbox, DSH, credential or
production state.

Planned commands:

```text
mf-rik grant-export  --state-dir <dir> --realm <realm> --trust <file>
                     --rik-key <seed-file> --rik-key-id <id> --out <bundle>
                     [--grant-id <id>] [--now <ts>] [--expires-at <ts>]
mf-rik grant-import  --state-dir <dir> --realm <realm> --trust <file>
                     --bundle <file> [--now <ts>] [--dry-run]
mf-rik revoke-export ... (same shape; revoke records)
mf-rik revoke-import ...
```

Bundle: `mf-rik-bundle/1`, strict JSON, JCS-signed by the exporting realm RIK
(`bundle_id`, `signer_realm`, `realm`, `created_at`, `expires_at`, `grants`,
`revokes`, `sig`). Records keep their own issuer RIK signatures. Import
verifies the bundle signature, expiry and realm, then every record signature
and binding, dedupes exact duplicates, rejects epoch rollback, keeps revokes
sticky, and applies atomically after a `--dry-run` plan; every applied import
is appended to `peer-grants-audit.jsonl`.

Not done yet: implementation, tests, Node↔Rust fixture parity, evidence.
