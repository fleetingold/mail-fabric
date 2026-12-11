# M4 name availability report — 2026-12-12

Report-only. No name is selected, no rename is performed, and no trademark
clearance is claimed.

## Method

- npm registry: direct registry HTTP HEAD/GET checks.
- GitHub: direct repository/org probe where it returned a definitive status.
- Domains: HTTP(S) probe only; unresolved/error is not proof of availability.
- Trademark: **not performed** in this slice; a formal search is still required.

## Results

| Candidate | npm | GitHub | `.dev`/`.io` | Notes |
|---|---|---|---|---|
| Missor | 404 | not confirmed | no 200 | Crypto token/wallet collision found in public search; not recommended for public branding |
| Cursarius | 404 | not confirmed | no 200 | A non-software company record exists; formal check required |
| Skeinwei | 404 | not confirmed | no 200 | Rejected as a primary name in `naming-decision-20261211.md` |
| Jingwein | 404 | 404 for `fleetingold/jingwein` | no 200 | Rejected as a primary name; looks like a typo |
| Skein | 200 | — | `skein.io` 200 | Occupied; not clean |
| Jingwei | 200 | — | — | Occupied; not clean |
| Veredus | — | — | `veredus.io` 200 | Occupied; removed |

## Status

```text
No candidate is approved.
No formal trademark clearance has been done.
No rename.
No push.
```

## Next gate

Before any public release:

```text
1. choose one candidate
2. re-run npm/GitHub/domain checks
3. formal trademark search
4. owner approval
5. only then rename
```
