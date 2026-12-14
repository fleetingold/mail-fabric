# Threat model update — M4.2 pre-public-beta

> **M4.5 note (2026-12-14):** this delta was prepared at base `0c904df`. The current audit base is
> `2566dbe`; read
> [third-party-audit-package-20261214.md](./third-party-audit-package-20261214.md) §5 for superseded
> facts before relying on an attack tree.

Date: 2026-12-14. Base: `0c904df0e687c584c8ad52d74d2cbbec9d3b7707`.
This is a **delta** against `docs/v2-p0/Mail-Fabric-v2-P0-威胁模型-STRIDE-20261211.md` (P0 design,
2026-12-11). It is not a replacement and not an audit result.

## 1. Why the P0 model is no longer sufficient

The P0 model described a design with a Broker/Relay, WSL/Windows realms, mobile control plane and a
v1 bridge. The current public-beta candidate is narrower in some places and wider in others:

| Change since P0 | Effect on the model |
|---|---|
| Three implementations (Node/Go/Rust) exist, with conformance but no proof of equivalence | attack surface is 3×; divergence is a first-class threat |
| Frozen protocol `mf/1.0.0` (wire `mf/0`) and a P2 transport profile | some P0 controls are now testable; some are explicitly not implemented |
| TLS/WSS, named pipe/Unix socket, opt-in mTLS, opt-in QUIC | new channel attacks and platform-specific ACL risks |
| `policy/1`, role registry/lease, RIK wire observe, grant quota | new authorization state and downgrade paths |
| Journal rotation/retention/compaction | replay-window and evidence-retention risks |
| Release provenance/DSSE, SBOM, dependency audit policy, GitHub Actions | a software-supply-chain boundary that P0 did not model |
| Public repository | repository settings and secret scanning are now security controls; public switch happened 2026-12-14 02:35 |

## 2. Assets (updated)

| ID | Asset | Change |
|---|---|---|
| A1 | message body/metadata | unchanged |
| A2 | RIK/SAK/TLS private keys | now also release signing key and test keys |
| A3 | role/lease/epoch and policy grants | expanded with `policy/1`, peer-grants |
| A4 | presence/online state | not implemented at base (P1 design only) |
| A5 | journal/audit/receipts | expanded with retention/compaction |
| A6 | quota/queue availability | expanded with local quota state/lock |
| A7 | model/session credentials | outside the system, still an injection target |
| A8 | migration/v1 data | not implemented at base |
| **A9** | **release artifacts + provenance/SBOM** | **new** |
| **A10** | **dependency/toolchain/CI integrity** | **new** |

## 3. Trust boundaries (updated)

| ID | Boundary | Change |
|---|---|---|
| TB1 | local process ↔ broker | same-user residual remains |
| TB2 | broker ↔ broker | TLS 1.2 floor by default; mTLS opt-in; QUIC TLS 1.3 |
| TB3 | realm ↔ realm | default deny; RIK-signed grant; RIK wire is observe-only at base |
| TB4 | broker ↔ local state | no at-rest encryption; 0700/ACL only |
| TB5 | local IPC (pipe/Unix socket) | DACL/mode; Node post-listen window; Rust default DACL |
| **TB6** | **release workflow ↔ artifact** | **new: GitHub Actions, secrets, provenance key** |
| **TB7** | **dependency graph ↔ build** | **new: npm/Go/Rust, vendored shim, OSV policy** |

TB6/TB7 are not in the P0 STRIDE table. They are added below as TM-S6, TM-T6, TM-I9, TM-R4.

## 4. STRIDE delta

Legend: `held` = control exists and has an anchor; `weakened` = control is partial or platform-specific;
`new` = new threat; `residual` = accepted/documented limitation.

| ID | Threat | Current control / evidence | Status |
|---|---|---|---|
| TM-S1 | forge `from`/message origin | Ed25519 envelope + SAK chain to pinned RIK (`trust.mjs:341`, Go/Rust equivalents) | held; key theft residual |
| TM-S2 | forge role holder | registry/lease/epoch, CAS; enforcement slices | weakened: no online revocation, no KMS; role transport is partial |
| TM-S3 | broker/peer impersonation | pinned CA, hostname/IP SAN, no system store; mTLS opt-in; QUIC mTLS | held; default without mTLS relies on envelope chain |
| TM-S4 | forge receipt/consumed | signed receipt + `receipt_for` + journal dedup | held; receipt key theft residual |
| TM-S5 | mobile impersonation | not implemented at base | OOS |
| **TM-S6** | **malicious/compromised GitHub Action or dependency** | **actions referenced by mutable tags; `permissions: contents: read`; lockfiles; OSV policy; branch protection/secret scanning/Dependabot enabled (owner verify)** | **weakened: action tags mutable** |
| TM-T1 | modify envelope in transit | Ed25519 over JCS; TLS | held |
| TM-T2 | modify local journal/queue | 0700/ACL, signature, one-fsync append | weakened: same-user/admin can rewrite; no at-rest integrity chain |
| TM-T3 | modify trace/metadata | metadata not signed/authorizing | held by design |
| TM-T4 | modify audit | policy decision audit, journal; no hash chain/external anchor | weakened |
| TM-T5 | modify policy/peer record | RIK-signed grants, trust file pin, file permissions | weakened: no online revocation/KMS |
| **TM-T6** | **tamper release artifact/provenance** | **in-toto statement + DSSE Ed25519; digest recomputation; checksums cover statement; beta.1 run succeeded but predates M4.1** | **held for signed runs; current signed path not yet executed on GitHub** |
| **TM-T7** | **retention/compaction re-enables replay** | **dry-run default; retained segments define replay window; documented** | **accepted residual; must be disclosed** |
| TM-R1 | sender repudiation | envelope signature + journal | held |
| TM-R2 | receiver repudiation | signed receipt + audit | held |
| TM-R3 | role transfer dispute | epoch/audit/CAS | weakened: no production audit anchor |
| **TM-R4** | **unsigned release passed off as official** | **workflow requires `RELEASE_PROVENANCE_KEY` + committed public key + valid DSSE; `provenance.verify.json` asserted before upload** | **held in code (`03daf60`, 2026-12-14, F-03 closed in code); key provisioning + signed tag run pending** |
| TM-I1 | broker/relay reads body | TLS; no E2E | residual (no E2E at base) |
| TM-I2 | cross-realm misdelivery | default deny + grant + address realm | held; transport does not validate `to` schema (F-01) |
| TM-I3 | logs/backups leak | no body logging by default; no backup implementation | weakened |
| TM-I4 | presence reconnaissance | not implemented | OOS |
| TM-I5 | push preview | not implemented | OOS |
| TM-I6 | WSL `/mnt/c` / `\\wsl$` | path checks in boundary guard; no live deployment | partial/OOS |
| TM-I7 | 777/wide permissions | state dir 0700; pipe DACL; Unix mode | weakened: Rust pipe default, Windows inheritance |
| **TM-I8** | **SBOM/dependency confusion or hidden vendored code** | **SBOM covers npm/Go/Rust; `paste` shim is local and documented** | **weakened: licenses NOASSERTION; shim not independently reviewed** |
| **TM-I9** | **private path/credential in release artifact** | **hygiene scanner, provenance repo URI sanitization** | **held for tested paths; scanner is pattern-based** |
| TM-D1 | message flood | local quota (opt-in), frame 1 MiB | weakened: quota off by default; no hard queue cap |
| TM-D2 | large message/attachment | frame 1 MiB; spec body 64 KiB | **weakened: envelope size not enforced (F-01)** |
| TM-D3 | wake storm | not implemented (no wake path at base) | OOS |
| TM-D4 | reconnect storm | no explicit connection cap; QUIC limits partial | weakened |
| TM-D5 | dedup/replay cache growth | 24 h TTL, capacity 10k, journal rebuild | held; capacity eviction is lossy |
| TM-D6 | disk full/WAL corruption | fail-closed corruption; retention; no disk watermark | weakened |
| TM-D7 | role lease churn | local registry; no rate limit | weakened |
| **TM-D8** | **quota lock/state DoS** | **O_EXCL lock, stale takeover, fail-closed E_UNAVAILABLE** | **held locally; shared-volume semantics untested** |
| TM-E1 | cross-realm shared role/roster | realm-scoped registry, grant | held |
| TM-E2 | address parsing bypass | strict JSON; address grammar at L1/L2 | weakened at transport admission (F-01) |
| TM-E3 | local token theft | loopback/socket; same-user residual | accepted residual |
| TM-E4 | admin API exposed | loopback only; bind refusal | held for tested paths |
| TM-E5 | algorithm downgrade | Ed25519-only, TLS floor, no fallback | held |
| TM-E6 | role split-brain | epoch/CAS; no distributed broker | held locally |
| TM-E7 | mobile elevation | not implemented | OOS |
| **TM-E8** | **policy observe→enforce silent downgrade** | **capability `policy/1` advertised only when enabled; missing capability rejects policy envelopes** | **held; verify every peer/direction** |
| **TM-E9** | **RIK wire grant injection/replay** | **bundle signature, pinned issuer, three-layer dedupe, observe-only writes** | **held in observe; enforce not implemented at base** |
| **TM-E10** | **CI workflow injection via untrusted PR/artifact** | **read-only token, no `pull_request_target`, artifact paths fixed; 7 required checks enabled (owner verify)** | **weakened: action tags mutable** |

## 5. New attack trees (abbreviated)

### 5.1 Release path

```text
compromise a mutable action tag
  -> read repository/token or inject into build
  -> produce a release artifact with valid checksums
  -> if signing key is absent, the release job fails at preflight (no unsigned artifact set)
  -> if the signature or committed public key is missing, the job fails before checksums/upload
  -> a consumer treats the artifact as official only after verifying the committed-key signature
```

Controls today: `permissions: contents: read`, environment `release` with reviewer, mandatory DSSE
Ed25519 signature verified against the committed public key, key-id pin, fail-closed preflight,
checksums, `provenance.verify.json` assertion, branch protection (7 checks), secret
scanning/push protection and Dependabot (owner verify). Remaining: SHA-pinned actions,
first signed tag run, artifact attestation/transparency log.

### 5.2 Envelope admission gap

```text
authenticated peer with a valid SAK
  -> sends a frame <= 1 MiB
  -> admission verifies chain/signature but not envelope schema/size
  -> body up to ~1 MiB is journaled and acked (spec default 64 KiB)
  -> consumer/queue memory amplification; malformed to/topic/headers may misroute
```

This requires a trusted SAK, so it is not an unauthenticated remote exploit. It is a protocol-conformance
and robustness gap; see F-01.

### 5.3 Retention replay

```text
operator enables retention with max_age_days < replay_ttl
  -> an old record is compacted/deleted with its segment
  -> the replay cache no longer contains its nonce
  -> the same envelope can be accepted again if it is still within its TTL/clock window
```

Documented; the public-beta operator must either keep retention >= max envelope TTL or accept the replay risk.

## 6. Residual risk register (owner acceptance required)

| ID | Residual | Current position | Public-beta decision |
|---|---|---|---|
| RR1 | same OS user can read another session's token/key | accepted realm-internal boundary | owner must re-accept for public beta |
| RR2 | same host admin can read plaintext | accepted; no E2E | disclose |
| RR3 | WSL `\\wsl$` read | no live WSL deployment at base | defer/OOS |
| RR4 | broker is TCB; compromise can read/forge realm | accepted; audit/backup not implemented | disclose |
| RR5 | mobile root/jailbreak | not implemented | OOS |
| RR6 | 3 implementations = 3× attack surface | conformance only | disclose |
| RR7 | 0-RTT duplicate traffic | not implemented | OOS |
| RR8 | legacy v1 unsigned | bridge only; no live bridge | OOS |
| RR9 | prompt injection in body | content is untrusted; no auto-exec | disclose; user training |
| RR10 | migration dual-write | no migration at base | OOS |
| **RR11** | **no at-rest encryption** | **journal/quota/registry plaintext under 0700/ACL** | **must be explicit in beta docs** |
| **RR12** | **no online revocation/KMS** | **static trust file + offline bundles** | **must be explicit** |
| **RR13** | **unsigned internal release possible** | **removed: signed provenance required for public and candidate artifacts; missing secret/key/signature fails closed** | **closed in code 2026-12-14; owner key provisioning + signed tag run pending** |
| **RR14** | **mutable CI actions** | **tags, not SHAs** | **P1 fix before public** |
| **RR15** | **public settings are owner-verified only** | **branch protection/secret scanning/Dependabot API requires auth (401)** | **authenticated snapshot before audit** |

## 7. Verification mapping

| Threat | Checklist rows |
|---|---|
| TM-S1/S2/S3/T1 | ENV-03, ENV-04, TLS-01..TLS-04, POL-01..POL-04 |
| TM-T2/T4/T5/T7 | JOURNAL-01..JOURNAL-05, POL-06/07 |
| TM-R4, TM-S6, TM-T6 | REL-04..REL-09, SUP-04..SUP-11 |
| TM-I2, TM-D2, TM-E2 | ENV-05, ENV-06, F-01 |
| TM-I7, TM-E3 | ACL-01..ACL-06 |
| TM-D1, TM-D8 | QUOTA-01..QUOTA-07 |
| TM-E8/E9 | POL-02..POL-06 |
| TM-D6, RR11, RR12 | JOURNAL-02..JOURNAL-07 |

## 8. What this update does not do

- It does not accept any residual risk on the owner's behalf.
- It does not prove that a listed control works on every platform; the checklist says where it is partial.
- It does not add a new protocol threat that requires a `spec/` change; if the auditor finds one, it must go
  through a new release identity, not an in-place edit of `mf/1.0.0`.
