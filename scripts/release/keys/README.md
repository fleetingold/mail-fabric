# Release provenance verification keys

This directory holds **public** keys only. A private key must never be added
here, committed to the repository, written to an artifact, or printed in a log.

| File | Purpose |
|---|---|
| `provenance-release.pub.pem` | Release trust anchor: Ed25519 SPKI PEM public key that verifies the DSSE envelope over `dist/provenance.intoto.json`. |

The policy
[`scripts/release/policies/artifact-provenance.json`](../policies/artifact-provenance.json)
pins the path in `releaseKey.publicKeyPath`. The release workflow derives the
key id (`sha256:<hex>` over the SPKI DER) from this file and verifies the
signature against it; the private-key secret alone is not trusted.

## State in this branch

`provenance-release.pub.pem` is intentionally **absent** in the M4.4 branch.
Until the owner provisions the key, the release workflow fails closed at the
preflight step. The absence is not an unsigned fallback.

## Provisioning and rotation

The full procedure (offline key generation, `release` environment secret,
public-key commit, rotation and revocation) is in
[`docs/m4.4-signed-release-20261214.md`](../../../docs/m4.4-signed-release-20261214.md).
Summary:

1. Generate an Ed25519 keypair on an offline/controlled machine.
2. Export only the public half with
   `node scripts/release/provenance.mjs export-public --key <private> --out scripts/release/keys/provenance-release.pub.pem`.
3. Put the private half in the `release` environment secret
   `RELEASE_PROVENANCE_KEY` (never in git).
4. Set `releaseKey.keyId` in the policy to the printed `sha256:<hex>`.
5. For rotation, commit the new public key and key id first, then replace the
   secret; keep the old public key in the release tag that it signed. Never
   reuse a retired private key.
