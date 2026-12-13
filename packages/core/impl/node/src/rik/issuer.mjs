// Issuer-side RIK signing for offline grant/revoke bundles.
//
// Reads only `<state-dir>/registry.json` (read-only), a trust file, an explicit
// RIK seed file and an output path. Builds the same `role-grant` /
// `role-grant-revoke` records the inbound verifier consumes, signs each record
// and the enclosing `mf-rik-bundle/1` with the issuer RIK, and writes the
// bundle atomically. The registry is never mutated and no wire/mailbox/DSH
// state is read.
//
// First slice (docs/rik-wire-design-20261213.md §W5): signer == issuer. The
// bundle is addressed to the receiving realm, while the signer realm is the
// local registry realm.

import crypto from "node:crypto";

import { loadRegistry, normalizeTopics } from "../registry.mjs";
import { isRealm, isUuidV7 } from "../transport/trust.mjs";
import { validateGrantRecord, validateRevokeRecord } from "../transport/peer-grants.mjs";
import { uuidv7 } from "../transport/uuid.mjs";
import {
  DEFAULT_BUNDLE_TTL_MS,
  MAX_BUNDLE_TTL_MS,
  RikError,
  signBundle,
  signRecord,
  writeFileAtomic,
} from "./announce.mjs";
import { readSeedBytes } from "./key-provider.mjs";
import { activeKeyIdFor } from "./keyring.mjs";

const GRANT_ID = /^grant-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const PRINCIPAL = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const TIMESTAMP_CANONICAL = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

function proto(reason, message) {
  return new RikError("E_PROTO", reason, message);
}

function policy(reason, message) {
  return new RikError("E_POLICY", reason, message);
}

function denied(reason, message) {
  return new RikError("E_REALM_DENIED", reason, message);
}

function canonicalTime(value, label) {
  if (typeof value !== "string" || !TIMESTAMP_CANONICAL.test(value)) {
    throw proto("timestamp_invalid", `${label} is not a canonical UTC timestamp`);
  }
  const millis = Date.parse(value);
  if (!Number.isFinite(millis) || new Date(millis).toISOString() !== value) {
    throw proto("timestamp_invalid", `${label} is not a canonical UTC timestamp`);
  }
  return value;
}

function decodeSeed(text) {
  const trimmed = text.trim();
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    return Buffer.from(trimmed, "hex");
  }
  if (/^[A-Za-z0-9_-]{43}$/.test(trimmed)) {
    const decoded = Buffer.from(trimmed, "base64url");
    if (decoded.length === 32) return decoded;
  }
  return null;
}

/**
 * Load a 32-byte Ed25519 seed through a key provider. A malformed key never
 * falls back to a generated or zero key. `provider` selects how the seed-file
 * bytes are obtained (`plaintext` default, or `dpapi`); the seed encoding and
 * all key-id validation are provider independent.
 */
export function loadRikKey(file, keyId, provider = "plaintext") {
  const raw = readSeedBytes(file, provider);
  const seed = decodeSeed(raw.toString("utf8"));
  raw.fill(0);
  if (seed === null) {
    throw proto("rik_key_invalid", "RIK seed must be 64 hex or 43 base64url characters");
  }
  if (typeof keyId !== "string" || keyId.length === 0 || keyId.length > 128) {
    seed.fill(0);
    throw proto("rik_key_id_invalid", "RIK key id must be 1..=128 characters");
  }
  const pkcs8 = Buffer.concat([PKCS8_ED25519_PREFIX, seed]);
  seed.fill(0);
  let privateKey;
  let publicKey;
  try {
    privateKey = crypto.createPrivateKey({
      key: pkcs8,
      format: "der",
      type: "pkcs8",
    });
    publicKey = Buffer.from(
      crypto.createPublicKey(privateKey).export({ format: "jwk" }).x,
      "base64url"
    );
  } finally {
    pkcs8.fill(0);
  }
  return { privateKey, publicKey, keyId };
}

function requirePinnedIssuer(trust, realm, key, rikKeyring = null) {
  const pinned = trust.realm(realm);
  if (!pinned) {
    throw denied("bundle_signer_unpinned", "the signing realm is not pinned in the trust store");
  }
  const keyringRealm = rikKeyring === null ? null : rikKeyring.realms.get(realm) ?? null;
  if (keyringRealm === null) {
    if (!pinned.rikPub.equals(key.publicKey) || pinned.rikKeyId !== key.keyId) {
      throw denied("bundle_key_mismatch", "the RIK seed does not match the pinned RIK for the realm");
    }
    return pinned;
  }
  const activeKeyId = activeKeyIdFor({ keyring: rikKeyring, trust, realm });
  const active = keyringRealm.keys.get(activeKeyId);
  if (!active) {
    throw denied("bundle_key_mismatch", "the active key is missing from the keyring");
  }
  if (activeKeyId !== key.keyId || !active.publicKey.equals(key.publicKey)) {
    throw denied("bundle_key_mismatch", "the RIK seed does not match the active key in the keyring");
  }
  return pinned;
}

function selectorMatches(grant, selector) {
  if (grant.from_role !== selector.from_role) return false;
  if (grant.to_realm !== selector.to_realm) return false;
  if (grant.to_role !== selector.to_role) return false;
  if (grant.valid_from !== selector.valid_from) return false;
  if (grant.valid_until !== selector.valid_until) return false;
  const grantTopics = [...grant.topics].sort();
  return (
    grantTopics.length === selector.topics.length &&
    grantTopics.every((topic, index) => topic === selector.topics[index])
  );
}

function selectGrant(store, { grantId, selector }) {
  if (typeof grantId === "string" && grantId.length > 0) {
    if (!GRANT_ID.test(grantId)) throw proto("grant_id", "grant id is invalid");
    const grant = store.grants[grantId];
    if (!grant) throw policy("grant_unknown", "the grant is not in the local registry");
    return grant;
  }
  if (!selector) {
    throw proto("record_selection", "either --grant-id or the full grant selector is required");
  }
  const matches = Object.values(store.grants).filter((grant) => selectorMatches(grant, selector));
  if (matches.length === 0) {
    throw policy("grant_unknown", "no registry grant matches the selector");
  }
  if (matches.length > 1) {
    throw policy("grant_ambiguous", "more than one registry grant matches the selector");
  }
  return matches[0];
}

function grantTopics(store, grant) {
  const role = store.roles[grant.from_role];
  if (!role) throw policy("role_unknown", "the grant references an unknown local role");
  const topics = [...grant.topics].sort();
  for (const topic of topics) {
    if (!role.topics.includes(topic)) {
      throw policy("grant_scope_widening", "grant widens the local role topic scope");
    }
  }
  return topics;
}

function grantBody(store, grant, { now, fromPrincipal }) {
  if (grant.revoked) {
    throw policy(
      "grant_revoked",
      "the grant is revoked in the local registry and cannot be signed as valid"
    );
  }
  const topics = grantTopics(store, grant);
  if (grant.to_realm === store.realm) {
    throw policy("grant_target_local", "a cross-realm grant must target another realm");
  }
  const nowMs = Date.parse(now);
  const untilMs = Date.parse(grant.valid_until);
  if (!Number.isFinite(untilMs) || nowMs > untilMs) {
    throw policy("grant_expired", "the grant window has already ended; it cannot be signed");
  }
  let principal = null;
  if (fromPrincipal !== undefined && fromPrincipal !== null) {
    if (typeof fromPrincipal !== "string" || !PRINCIPAL.test(fromPrincipal)) {
      throw proto("invalid_principal", "--from-principal is invalid");
    }
    principal = fromPrincipal;
  }
  return {
    type: "role-grant",
    v: 0,
    grant_id: grant.grant_id,
    from_realm: store.realm,
    to_realm: grant.to_realm,
    from_role: grant.from_role,
    to_role: grant.to_role,
    topics,
    role_epoch: store.roles[grant.from_role].role_epoch,
    registry_epoch: store.registry_epoch,
    from_principal: principal,
    valid_from: grant.valid_from,
    valid_until: grant.valid_until,
    issued_at: now,
  };
}

function revokeBody(store, grant, { now }) {
  if (!grant.revoked) {
    throw policy("grant_not_revoked", "the grant has not been revoked in the local registry");
  }
  if (typeof grant.revoked_at !== "string" || grant.revoked_at.length === 0) {
    throw policy("grant_not_revoked", "the revoked grant has no revoked_at");
  }
  if (Date.parse(grant.revoked_at) > Date.parse(now)) {
    throw policy("revoke_not_yet_valid", "revoked_at is in the future");
  }
  return {
    type: "role-grant-revoke",
    v: 0,
    grant_id: grant.grant_id,
    from_realm: store.realm,
    to_realm: grant.to_realm,
    from_role: grant.from_role,
    to_role: grant.to_role,
    revoked_at: grant.revoked_at,
  };
}

function resolveBundleTimes({ now, expiresAt }) {
  const nowMs = Date.parse(now);
  let expiresMs;
  if (expiresAt === undefined || expiresAt === null) {
    expiresMs = nowMs + DEFAULT_BUNDLE_TTL_MS;
  } else {
    expiresMs = Date.parse(canonicalTime(expiresAt, "expires_at"));
    if (expiresMs < nowMs) {
      throw proto("bundle_timestamp", "--expires-at must not be before --now");
    }
  }
  if (expiresMs - nowMs > MAX_BUNDLE_TTL_MS) {
    throw policy("bundle_timestamp", "bundle validity must not exceed 30 days");
  }
  return new Date(expiresMs).toISOString();
}

function resolveBundleId(bundleId, now) {
  if (bundleId === undefined || bundleId === null) {
    return `bundle-${uuidv7(Date.parse(now))}`;
  }
  if (typeof bundleId !== "string" || !bundleId.startsWith("bundle-")) {
    throw proto("bundle_id", "--bundle-id must be bundle-<uuidv7>");
  }
  if (!isUuidV7(bundleId.slice("bundle-".length))) {
    throw proto("bundle_id", "--bundle-id must be bundle-<uuidv7>");
  }
  return bundleId;
}

function signOptions(options, kind) {
  const { stateDir, realm, trust, key, now, expiresAt, bundleId, out, dryRun = false } = options;
  const store = loadRegistry(stateDir);
  if (typeof realm !== "string" || !isRealm(realm)) {
    throw proto("realm_invalid", "--realm is not a valid realm");
  }
  if (store.realm !== realm) {
    throw denied(
      "registry_realm_mismatch",
      "the local registry realm does not match --realm"
    );
  }
  requirePinnedIssuer(trust, realm, key, options.rikKeyring ?? null);  const grant = selectGrant(store, {
    grantId: options.grantId,
    selector: options.selector,
  });
  if (grant.from_realm !== store.realm) {
    throw denied("grant_issuer_not_local", "only the local realm authority can sign this grant");
  }
  if (!isRealm(grant.to_realm)) {
    throw proto("grant_target_realm", "the grant target realm is invalid");
  }
  const body =
    kind === "grant"
      ? grantBody(store, grant, { now, fromPrincipal: options.fromPrincipal })
      : revokeBody(store, grant, { now });
  const record = signRecord(key, body);
  const invalid =
    kind === "grant" ? validateGrantRecord(record) : validateRevokeRecord(record);
  if (invalid !== null) {
    throw new RikError("E_INTERNAL", "record_invalid", `signed record is invalid: ${invalid}`);
  }
  const records = kind === "grant" ? { grants: [record], revokes: [] } : { grants: [], revokes: [record] };
  const expires = resolveBundleTimes({ now, expiresAt });
  const id = resolveBundleId(bundleId, now);
  const signed = signBundle({
    key,
    signerRealm: store.realm,
    targetRealm: grant.to_realm,
    now,
    expiresAt: expires,
    bundleId: id,
    grants: records.grants,
    revokes: records.revokes,
  });
  if (!dryRun) {
    writeFileAtomic(out, signed.bytes);
  }
  const plan =
    kind === "grant"
      ? [
          {
            kind: "grant",
            grant_id: record.grant_id,
            role_epoch: record.role_epoch,
            registry_epoch: record.registry_epoch,
          },
        ]
      : [{ kind: "revoke", grant_id: record.grant_id, revoked_at: record.revoked_at }];
  return {
    ok: true,
    dry_run: dryRun,
    written: !dryRun,
    bundle_id: id,
    out,
    sha256: signed.sha256,
    signer_realm: store.realm,
    realm: grant.to_realm,
    created_at: now,
    expires_at: expires,
    counts: {
      grants: kind === "grant" ? 1 : 0,
      revokes: kind === "revoke" ? 1 : 0,
    },
    records: plan,
  };
}

/**
 * Build and sign one grant bundle from the issuer's local registry.
 *
 * @param {object} options
 * @param {string} options.stateDir  directory containing `registry.json`
 * @param {string} options.realm     issuer realm (must equal the registry realm)
 * @param {object} options.trust     TrustStore
 * @param {object} options.key       result of `loadRikKey`
 * @param {string} options.now       canonical import/sign time
 * @param {string} [options.grantId]
 * @param {object} [options.selector] {from_role,to_realm,to_role,topics,valid_from,valid_until}
 * @param {string} [options.fromPrincipal]
 * @param {string} [options.expiresAt]
 * @param {string} [options.bundleId]
 * @param {string} options.out
 * @param {boolean} [options.dryRun]
 */
export function signGrant(options) {
  return signOptions(options, "grant");
}

/** Build and sign one revoke bundle from the issuer's local registry. */
export function signRevoke(options) {
  return signOptions(options, "revoke");
}

/**
 * Parse the documented selector flags into the canonical selector used by
 * `selectGrant`. All six flags are required together.
 */
export function buildSelector({ fromRole, toRealm, toRole, topics, validFrom, validUntil }) {
  if (fromRole === undefined && toRealm === undefined && toRole === undefined && topics === undefined) {
    return null;
  }
  if (
    fromRole === undefined ||
    toRealm === undefined ||
    toRole === undefined ||
    topics === undefined ||
    validFrom === undefined ||
    validUntil === undefined
  ) {
    throw proto(
      "record_selection",
      "the grant selector requires --from-role, --to-realm, --to-role, --topics, --valid-from and --valid-until"
    );
  }
  return {
    from_role: fromRole,
    to_realm: toRealm,
    to_role: toRole,
    topics: normalizeTopics(
      topics
        .split(",")
        .map((topic) => topic.trim())
        .filter((topic) => topic.length > 0),
      "topics"
    ).sort(),
    valid_from: canonicalTime(validFrom, "valid_from"),
    valid_until: canonicalTime(validUntil, "valid_until"),
  };
}

export { canonicalTime };
