# Registry / grant / lease slice — 2026-12-13

Status: **WIP**. Base `master` @ `9f23a8c`; independent worktree
`..\mail-fabric-registry`, branch `feat/grant-lease-registry`. This is the
second segment of the approved O9 split (`policy/1` observe first, grant/lease
second). No push, no transport enforce, no DSH/mailbox/role/credential access.

## Scope

- A local, per-realm registry store (`registry.json`) with role-to-principal
  bindings, per-role topic scopes, leases (`lease_id`, `role_epoch`, `fence`,
  `expires_at`), `registry_epoch`, and cross-realm grants.
- Strict JSON load (duplicate keys, depth, UTF-8/BOM, unknown fields, range
  validation); atomic tmp+fsync+rename writes; corrupt or missing stores fail
  closed (`E_UNAVAILABLE`) and are never overwritten by a mutation.
- Node and Go management CLIs: `init`, `show`, `verify`, `role-list`,
  `lease-claim`, `lease-renew`, `lease-release`, `lease-transfer`,
  `lease-revoke`, `grant-create`, `grant-revoke`, `grant-list`, `grant-check`,
  `report`, `maintain`, `audit`. Every mutation supports `--dry-run`;
  `maintain` is dry-run unless `--apply`.
- Lease TTL bounds; tombstones retained for
  `max(lease TTL, grant validity) + clock skew`, never shorter than 180 days;
  revoked lease grant references cannot revive while the tombstone is live.
- Tests: forged/stale holder and epoch, cross-realm default deny, topic
  enumeration (byte-identical denials, no echo), epoch increments, revoked and
  expired lease/grant, corrupt/unavailable registry fail-closed, Node/Go parity.

## Store (v1, internal state, not the frozen mf/0 wire)

```json
{
  "registry": "mf-registry/1",
  "realm": "win-a",
  "registry_epoch": 3,
  "updated_at": "2026-12-13T04:00:00.000Z",
  "roles": {
    "main": {
      "role": "main",
      "holder": "session-...",
      "lease_id": "lease-...",
      "role_epoch": 2,
      "fence": 2,
      "topics": ["task", "info"],
      "lease_ttl_ms": 60000,
      "expires_at": "2026-12-13T04:01:00.000Z",
      "handover": "pending",
      "revoked": false,
      "updated_at": "..."
    }
  },
  "grants": {
    "grant-...": {
      "grant_id": "grant-...",
      "from_realm": "win-a",
      "to_realm": "wsl-b",
      "from_role": "main",
      "to_role": "ops",
      "topics": ["task"],
      "valid_from": "...",
      "valid_until": "...",
      "revoked": false,
      "revoked_at": null,
      "created_at": "...",
      "updated_at": "..."
    }
  },
  "tombstones": {
    "lease:<lease-id>": {
      "kind": "lease", "lease_id": "lease-...", "role": "main",
      "role_epoch": 1, "reason": "revoked",
      "at": "...", "retain_until": "..."
    }
  },
  "audit": [
    { "seq": 1, "at": "...", "op": "lease.claim", "registry_epoch": 1,
      "role": "main", "lease_id": "lease-...", "role_epoch": 1 }
  ]
}
```

Every record has a closed key set. Epochs are safe integers ≥ 0, role epochs
start at 1, and each applied mutation increments `registry_epoch`; `renew` does
not increment `role_epoch`. Timestamps are canonical RFC 3339 UTC with
milliseconds (`toISOString()` shape).

## Retention

`retention_ms = max(lease_ttl_ms, grant_validity_ms) + clock_skew_ms`, with a
hard floor of 180 days. Lease tombstones use the terminating lease TTL; grant
tombstones additionally retain until `valid_until + skew` so a revoked grant
cannot be revived before its original window ends. `maintain` removes a
tombstone only when `now >= retain_until`, and the role epoch never decreases.

## Out of scope

- Transport/data-plane enforcement, `enforce` mode, and `policy/1` evaluator
  changes (next segment).
- RIK signature verification for grants: grants are local authority records in
  this slice; signing/verification is deferred and documented.
- Rust: status-only, no registry implementation.
- Conformance scenarios, `spec/` changes, and any production, mailbox, DSH or
  credential state.

## Verification (to be filled at close)

```powershell
node --test packages/core/impl/node/test/registry.test.mjs
cd packages/core/impl/go; go test ./...
npm test
git diff master -- spec      # empty
```
