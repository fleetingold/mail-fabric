# mail-fabric {{VERSION}}

Status: **{{STATUS}}** — pre-release; not published.
Date: {{DATE}}
Tag: `v{{VERSION}}` (annotated; local unless the owner confirms a push)
Commit: `{{COMMIT}}`
Previous: `{{PREVIOUS_TAG}}`
Protocol: `mf/1.0.0` (wire `mf/0`) — unchanged by this release

## Highlights

<!-- Fill manually: 2-5 user-visible bullets. Do not claim unverified behavior. -->
- TBD

## Changes

{{CHANGES}}

## Compatibility

- Package version: `{{VERSION}}`; protocol version: `mf/1.0.0` (wire `mf/0`).
- Frozen `spec/` tree: unchanged by this release candidate; verify with
  `npm run verify:freeze`.
- Toolchains: Node.js >= 20, the Go version in `packages/core/impl/go/go.mod`, and stable
  Rust for the Rust implementation.

## Security

- No known high/critical dependency advisory at release time; see the dependency scan
  evidence and `dist/sbom.spdx.json` for the resolved inventory.
- Tracked-tree secret and hygiene scan: `npm run hygiene:check` PASS.
- No production, DSH or live mailbox state was accessed.

## Artifacts

| Artifact | Description |
|---|---|
| `mail-fabric-core-{{VERSION}}.tgz` | `npm pack` of `@mail-fabric/core` (private; not published) |
| `mf-broker-{{VERSION}}-linux-x86_64` | Go broker, linux/amd64 |
| `mf-broker-{{VERSION}}-windows-x86_64.exe` | Go broker, windows/amd64 |
| `mf-quota-...`, `mf-registry-...` | Go auxiliary CLIs, same targets |
| `mf-broker-{{VERSION}}-linux-x86_64.rust` | Rust broker, linux/x86_64 |
| `sbom.spdx.json` | SPDX 2.3 SBOM for the release unit |
| `SHA256SUMS` | SHA-256 checksums for every artifact above |

Verify the artifacts:

```bash
cd dist
sha256sum -c SHA256SUMS
```

## Verification

- CI: the required checks in `docs/branch-protection.md` passed on `{{COMMIT}}`.
- Release workflow: tag build, SBOM, checksums and artifact upload.
- Dependency scan: `npm audit`, OSV and Go vulnerability checks; see the workflow run.
- Not run / not claimed: TBD.

## Known issues and limits

- TBD (link issues or documented limitations)

## Rollback

- No publication occurred: delete the workflow run and its artifacts.
- Local tag: `git tag -d v{{VERSION}}`.
- Re-run: push a corrected annotated tag, or run the release workflow manually on the
  fixed commit.

## No production / no publication

This tag creates build artifacts only. It does not push to a remote, publish to npm,
create a GitHub release, or change repository visibility.
