# Realm boundary v0 (frozen configuration guard)

**Status**: Part of the frozen `mf/1.0.0` release. The guard validates a realm configuration
and produces policy violations; it is not a live enforcement mechanism. It reads no mailbox,
roster, key or credential file.

## Why

P0 makes the WSL realm a separate trust/key/role/store domain from the Windows realm.
Sharing the Windows maildir, `owner.json`, role roster or credentials would mix two
realms. The P1 guard makes the dangerous configurations explicit and testable before any
live WSL integration (P3).

## Rules

| Rule | Requirement | Rejection code |
|---|---|---|
| W1 | Store is POSIX/ext4 for WSL; not `/mnt/<drive>`, `//wsl$`, UNC, 9p/drvfs/cifs/nfs/smb | `E_POLICY` |
| W2 | No shared Windows mailbox, `owner.json`, role roster, `roleOwners`, or v1 maildir as the v2 store | `E_POLICY` |
| W3 | No Windows `.credentials.yaml`, DPAPI or TLS key copy outside Windows | `E_POLICY` |
| W4 | `shared_role_registry=false`; role namespace is per realm | `E_POLICY` |
| W5 | WSL/Linux/macOS listen on Unix socket or loopback only; no public/`0.0.0.0` | `E_POLICY` |
| W6 | Cross-realm presence is `none` or `coarse`; never `full` (no pid/cwd leakage) | `E_POLICY` |
| W7 | Backup/export is POSIX-local and not on `/mnt` or a Windows share | `E_POLICY` |
| P1 | Store dir mode `0700`, key files `0600`; no group/other bits | `E_POLICY` |
| P2 | Realm id grammar `^[a-z][a-z0-9-]{2,31}$` | `E_PROTO` for shape, `E_POLICY` otherwise |

## Config contract

The guard accepts the object documented by `spec/schemas/boundary-config.v0.schema.json`:
`realm_id`, `platform`, `store_path`, `fs_type`, `dir_mode`, `file_mode`,
`shared_windows_mailbox`, `shared_role_registry`, `v1_mailbox_path`,
`credential_source`, `credential_path`, `listen`, `backup_path`,
`cross_realm_presence`.

- A shape error (unknown platform/listen kind/mode syntax/bad realm id) is `E_PROTO`.
- A policy violation is `E_POLICY` plus `detail.boundary_rule`.
- Valid configurations produce `ok:true`, empty `violations`, and a `checks` array.

## What this is not

- It is **not** a live check of the filesystem or kernel. The P3 implementation must add
  `statfs`/mount-type checks, ACL checks, socket binding and an actual WSL run.
- It implements the boundary consequences of D1-A (separate `win-a`/`wsl-b` realms),
  D6-A (cross-realm wake deny), D8/D10-A (no shared Windows roster; WSL peering is P3) and
  D4-A (no Windows credential copy). It does **not** implement federation, peering or live
  key custody; those remain P3/P5.
- It does **not** read or copy credentials. The guard validates path strings only.

## Verification in P1

- `spec/vectors/boundary.v0.json` contains positive WSL/Windows/Linux configs and
  negative cases for W1–W7/P1.
- `conformance` runs these vectors against each buildable implementation via
  `boundary.check`; the Node skeleton passes all of them.
- Live WSL validation is blocked in this environment: the DSH process runs as
  `nt authority\system`, and WSL returns `WSL_E_LOCAL_SYSTEM_NOT_SUPPORTED`. This is an
  environmental limitation, not a policy decision; it is recorded in `docs/p1-status.md`.
