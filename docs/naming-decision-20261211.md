# Naming decision — 2026-12-11

## Current status

- Internal codename remains **mail-fabric**.
- No formal renaming yet.
- Do not rename repo/package until a name passes availability checks.

## Names evaluated and not selected

### Skeinwei

- Meaning: English "skein" + Chinese/romanized "wei" (纬, weft).
- Decision: **not selected as a primary name**.
- Reason: hybrid with unclear pronunciation and weak brand readability; not selected.
- Registration: `npm skeinwei` was 404 at check time; GitHub/domain availability not confirmed, so this is **not** a claim of availability.

### Jingwein

- Meaning: "Jingwei" (经纬) + `n`; the added `n` has no semantic role.
- Decision: **not selected**.
- Reason: reads like a typo of Jingwei; unclear pronunciation; not selected.
- Registration: `npm jingwein` was 404 at check time; GitHub/domain availability not confirmed.

## Prior candidates / collisions

- **Skein**: npm package exists; `skein.io` returned HTTP 200. Not clean.
- **Jingwei**: npm package exists. Not clean.
- **Missor**: crypto token/wallet collision found; not recommended for public branding.
- **Cursarius**: candidate only; formal trademark/domain/package checks not completed.

## Naming policy from here

1. Availability first: npm / GitHub / `.dev` / `.io` / trademark.
2. Do not present a name as recommended before checks.
3. Only present candidates that pass the availability filter.
4. Keep **mail-fabric** as the internal codename meanwhile.
5. Focus next on v1 integration and dogfood, not branding.

## Next

- Keep `mail-fabric` internal.
- Do not rename or migrate yet.
- After v1 integration/dogfood, run an availability-first naming batch.
