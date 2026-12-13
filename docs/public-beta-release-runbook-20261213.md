# Public beta release runbook

Date: 2026-12-13.
Status: prepared, not executed. Owner GO is required before the repository becomes
public.

## Accepted private-repo limits

The private free repository cannot enable:

```text
branch protection (403)
required reviewers (422)
secret scanning / push protection (422)
```

Accepted for the private phase:

```text
release environment `release` exists with a v* tag policy
Dependabot alerts and security updates are enabled
branch protection and secret scanning are deferred to the public switch
```

## Pre-switch gates

```text
[ ] owner public GO recorded
[ ] master CI green at the release commit
[ ] dependency scan blocking=0
[ ] release:version / required-checks / release:test PASS
[ ] SBOM + checksums dry-run PASS
[ ] no private paths or credentials in the repository
[ ] release notes for the beta version prepared
[ ] tag/release name and version approved
```

## Switch sequence

Run from the authenticated desktop session:

```text
1. switch visibility
   gh api -X PATCH repos/fleetingold/mail-fabric -f private=false

2. apply branch protection immediately
   node scripts/release/required-checks.mjs --print-payload |
     gh api -X PUT repos/fleetingold/mail-fabric/branches/master/protection --input -

3. enable secret scanning / push protection
   gh api -X PATCH repos/fleetingold/mail-fabric \
     -f security_and_analysis[secret_scanning][status]=enabled \
     -f security_and_analysis[secret_scanning_push_protection][status]=enabled

4. confirm Dependabot remains enabled

5. verify
   node scripts/release/required-checks.mjs --remote

6. only after 2-5 pass: push the beta tag and let release.yml build artifacts
```

## Rollback

```text
gh api -X PATCH repos/fleetingold/mail-fabric -f private=true
```

If branch protection/secret scanning were enabled, remove them only after the
repository is private again. No data is deleted by visibility changes.

## Non-goals

```text
no npm publish
no production deployment
no live mailbox/DSH state
```
