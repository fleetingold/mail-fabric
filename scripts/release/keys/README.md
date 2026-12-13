# Release provenance verification keys

This directory holds **public** keys only. A private key must never be added
here, committed to the repository, written to an artifact, or printed in a log.

| File | Purpose |
|---|---|
| `provenance-release.pub.pem` | Release trust anchor: Ed25519 SPKI PEM public key that verifies the DSSE envelope over `dist/provenance.intoto.json`. Key id `sha256:0429a6a8fa9f0625a77412d94d5e093a3623e4bd09375baffbbeb0f070194b8d`. |

The policy
[`scripts/release/policies/artifact-provenance.json`](../policies/artifact-provenance.json)
pins the path in `releaseKey.publicKeyPath` and the fingerprint in
`releaseKey.keyId`. The release workflow derives the key id (`sha256:<hex>` over
the SPKI DER) from this file and verifies the signature against it; the
private-key secret alone is not trusted.

## State in this branch

The release key is provisioned on `release/release-key-20261214`:

- `provenance-release.pub.pem` is committed here and pinned by the policy;
- the private half is outside the repository with an owner-only ACL, was not
  printed, and is not committed;
- the GitHub `release` environment secret `RELEASE_PROVENANCE_KEY` is set by the
  owner/desktop, not by this branch;
- no tag, publish or push was performed.

The full record, usage and rotation procedure is in
[`docs/m4.4-release-key-20261214.md`](../../../docs/m4.4-release-key-20261214.md).

## Provisioning and rotation

Use the key generator; it writes only the public half here and prints only the
public path and fingerprint:

```bash
node scripts/release/keygen.mjs \
  --private-out "<outside-repository-secrets-dir>/provenance-release.pem" \
  --owner "<DOMAIN\\owner>"
```

`--owner` is Windows-only and is required when the generator runs as a service
account but the key must belong to the interactive desktop owner. The generator
sets the private file ACL to the owner only, verifies it, and never prints the
private path or bytes.

1. Generate the pair outside the repository and record the printed
   `sha256:<hex>` fingerprint.
2. Set `releaseKey.keyId` to that fingerprint, commit the public key and the
   policy together.
3. Put the private half in the GitHub `release` environment secret
   `RELEASE_PROVENANCE_KEY` (never in git).
4. For rotation, generate a new pair to a new private path, pass `--force` to
   replace the committed public key, update `releaseKey.keyId`, and commit both
   in one change. Then replace the secret; keep the old public key in the
   release tag it signed. Never reuse a retired private key.
5. A compromised key must be rotated immediately and a revocation note
   published; historical tags keep the old public key only for verification.

`--force` is destructive: it overwrites the trust anchor. Review `git diff`
before committing a rotation.
