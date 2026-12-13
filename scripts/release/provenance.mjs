#!/usr/bin/env node
// Create, sign and verify in-toto/SLSA provenance for the release artifact set.
//
// The statement is in-toto v1 with the SLSA provenance v1 predicate. The
// signature is a DSSE envelope with an Ed25519 key. Both the statement and the
// signing constraints come from scripts/release/policies/artifact-provenance.json;
// the policy is machine-readable so a verifier does not have to trust this
// script's defaults.
//
// Key policy (enforced, not just documented):
//   * a private key tracked by git is always rejected;
//   * a private key inside the repository is rejected unless --test-key is set
//     and the file name matches the policy's test-key pattern;
//   * a test key is for local verification only and is never a release signature;
//   * production keys are supplied from outside the repository (environment
//     secret / KMS) through --key.
//
// Usage:
//   node scripts/release/provenance.mjs create --dir dist --version 0.1.0-beta.1 \
//     --tag v0.1.0-beta.1 --commit <sha> --out dist/provenance.intoto.json
//   node scripts/release/provenance.mjs generate-key --out <dir>
//   node scripts/release/provenance.mjs sign --statement dist/provenance.intoto.json \
//     --key <private-key.pem> --out dist/provenance.dsse.json
//   node scripts/release/provenance.mjs verify --statement dist/provenance.intoto.json \
//     --signature dist/provenance.dsse.json --public-key <public-key.pem> --dir dist
//   node scripts/release/provenance.mjs verify --statement dist/provenance.intoto.json \
//     --dir dist --public-release
//   node scripts/release/provenance.mjs public-key-path
//   node scripts/release/provenance.mjs export-public --key <private-key.pem> \
//     --out scripts/release/keys/provenance-release.pub.pem
//
// `--public-release` always requires a signature and, unless --public-key names
// an explicit test key, verifies against the public key committed at the path
// in the policy's `releaseKey.publicKeyPath`. A missing public key fails closed.
//
// Exit codes: 0 = pass, 1 = verification failure, 2 = usage/I/O/policy error.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  REPO_ROOT,
  git,
  parseArgs,
  readJson,
  readText,
  repoRelative,
  sha256File,
  toPosix,
  walkFiles,
  writeText,
} from "./lib.mjs";

const DEFAULT_POLICY = path.join(
  REPO_ROOT,
  "scripts/release/policies/artifact-provenance.json"
);
const SCRIPT_PATH = fileURLToPath(import.meta.url);
const TYPES = {
  schema: "mf-artifact-provenance-policy/1",
};
const DATE_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/;
const COMMIT_RE = /^[0-9a-f]{40}$/;

function requireString(value, field) {
  if (typeof value !== "string" || value.length === 0) {
    throw new Error(`policy: ${field} must be a non-empty string`);
  }
  return value;
}

function requireBoolean(value, field) {
  if (typeof value !== "boolean") {
    throw new Error(`policy: ${field} must be a boolean`);
  }
  return value;
}

function requireArray(value, field) {
  if (!Array.isArray(value) || value.length === 0) {
    throw new Error(`policy: ${field} must be a non-empty array`);
  }
  return value;
}

function loadPolicy(file) {
  const absolute = path.resolve(file);
  if (!fs.existsSync(absolute)) {
    throw new Error(`policy not found: ${absolute}`);
  }
  const policy = readJson(absolute);
  if (policy.schema !== TYPES.schema) {
    throw new Error(`policy: schema must be ${TYPES.schema}`);
  }
  requireString(policy.version, "version");
  requireString(policy.reviewedAt, "reviewedAt");
  requireString(policy.owner, "owner");

  const statement = policy.statement ?? {};
  requireString(statement.type, "statement.type");
  requireString(statement.predicateType, "statement.predicateType");
  requireString(statement.buildType, "statement.buildType");
  if (statement.digestAlgorithm !== "sha256") {
    throw new Error("policy: statement.digestAlgorithm must be sha256");
  }

  const signature = policy.signature ?? {};
  if (signature.format !== "DSSE") {
    throw new Error("policy: signature.format must be DSSE");
  }
  requireString(signature.payloadType, "signature.payloadType");
  if (signature.algorithm !== "Ed25519") {
    throw new Error("policy: signature.algorithm must be Ed25519");
  }
  const keyIdPrefix = requireString(signature.keyIdPrefix, "signature.keyIdPrefix");
  requireBoolean(
    signature.requiredForPublicRelease,
    "signature.requiredForPublicRelease"
  );
  requireBoolean(
    signature.requiredForInternalCandidate,
    "signature.requiredForInternalCandidate"
  );
  if (signature.requiredForPublicRelease !== true) {
    throw new Error("policy: signature.requiredForPublicRelease must be true");
  }
  if (signature.requiredForInternalCandidate !== true) {
    throw new Error(
      "policy: signature.requiredForInternalCandidate must be true; unsigned artifacts are not a release output"
    );
  }
  const productionStorage = requireArray(
    signature.productionKeyStorage,
    "signature.productionKeyStorage"
  );
  const forbiddenStorage = requireArray(
    signature.forbiddenKeyStorage,
    "signature.forbiddenKeyStorage"
  );
  if (
    !productionStorage.some((entry) =>
      /secret|kms|hsm/i.test(String(entry))
    )
  ) {
    throw new Error("policy: productionKeyStorage must name a secret/KMS/HSM source");
  }
  if (
    !forbiddenStorage.some((entry) =>
      /repository|tracked|workflow|artifact/i.test(String(entry))
    )
  ) {
    throw new Error(
      "policy: forbiddenKeyStorage must forbid repository/tracked key storage"
    );
  }
  const testKey = signature.testKey ?? {};
  requireBoolean(testKey.allowed, "signature.testKey.allowed");
  const testKeyPattern = requireString(
    testKey.filenamePattern,
    "signature.testKey.filenamePattern"
  );
  requireBoolean(
    testKey.mustBeUntracked,
    "signature.testKey.mustBeUntracked"
  );
  if (testKey.explicitFlag !== "--test-key") {
    throw new Error("policy: signature.testKey.explicitFlag must be --test-key");
  }

  // The release trust anchor is the public key committed to the repository.
  // The signing secret is only accepted when its signature verifies against
  // this key; a missing or malformed in-repo key is a release blocker.
  const releaseKey = policy.releaseKey ?? {};
  const publicKeyPath = toPosix(
    requireString(releaseKey.publicKeyPath, "releaseKey.publicKeyPath")
  );
  if (
    path.posix.isAbsolute(publicKeyPath) ||
    publicKeyPath.startsWith("../") ||
    publicKeyPath.includes("/../")
  ) {
    throw new Error(
      "policy: releaseKey.publicKeyPath must be a repository-relative path"
    );
  }
  if (!publicKeyPath.startsWith("scripts/release/keys/")) {
    throw new Error(
      "policy: releaseKey.publicKeyPath must stay under scripts/release/keys/"
    );
  }
  let releaseKeyId = null;
  if (releaseKey.keyId !== null && releaseKey.keyId !== undefined) {
    requireString(releaseKey.keyId, "releaseKey.keyId");
    if (!/^sha256:[0-9a-f]{64}$/.test(releaseKey.keyId)) {
      throw new Error(
        "policy: releaseKey.keyId must be null or sha256:<64 lowercase hex>"
      );
    }
    releaseKeyId = releaseKey.keyId;
  }

  const artifacts = policy.artifacts ?? {};
  requireBoolean(
    artifacts.requireAtLeastOneSubject,
    "artifacts.requireAtLeastOneSubject"
  );
  const auxiliary = requireArray(artifacts.auxiliaryFiles, "artifacts.auxiliaryFiles");
  if (!auxiliary.every((entry) => typeof entry === "string" && entry.length > 0)) {
    throw new Error("policy: artifacts.auxiliaryFiles entries must be non-empty strings");
  }
  const verification = policy.verification ?? {};
  requireBoolean(
    verification.requireSignatureForPublicRelease,
    "verification.requireSignatureForPublicRelease"
  );
  if (verification.requireSignatureForPublicRelease !== true) {
    throw new Error(
      "policy: verification.requireSignatureForPublicRelease must be true"
    );
  }
  requireArray(verification.checks, "verification.checks");

  return {
    path: absolute,
    policy,
    statement,
    signature: { ...signature, keyIdPrefix },
    testKey: { ...testKey, filenamePattern: testKeyPattern },
    releaseKey: { publicKeyPath, keyId: releaseKeyId },
    artifacts: { ...artifacts, auxiliaryFiles: auxiliary },
    verification,
  };
}

function globToRegExp(pattern) {
  const escaped = pattern
    .split("*")
    .map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))
    .join(".*");
  return new RegExp(`^${escaped}$`, "i");
}

function nowIso() {
  return new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
}

function parseIsoDate(value, field) {
  if (typeof value !== "string" || !DATE_RE.test(value)) {
    throw new Error(`${field} must be an ISO-8601 UTC timestamp (YYYY-MM-DDTHH:MM:SSZ)`);
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    throw new Error(`${field} is not a valid timestamp: ${value}`);
  }
  return date;
}

function isInside(root, target) {
  const relative = path.relative(root, path.resolve(target));
  return relative !== "" && !relative.startsWith("..") && !path.isAbsolute(relative);
}

function sanitizeRepoUri(uri) {
  if (typeof uri !== "string" || uri.length === 0) return "git+local";
  const scp = /^git@([^:]+):(.+)$/.exec(uri);
  if (scp !== null) return `https://${scp[1]}/${scp[2]}`;
  try {
    const parsed = new URL(uri);
    if (parsed.protocol === "https:" || parsed.protocol === "http:") {
      parsed.username = "";
      parsed.password = "";
      return parsed.toString();
    }
  } catch {
    // Local paths and unsupported URL forms are not published in the statement.
  }
  return "git+local";
}

function repoUri() {
  try {
    return sanitizeRepoUri(git(["config", "--get", "remote.origin.url"]));
  } catch {
    return "git+local";
  }
}

function publicKeyId(publicKey, prefix) {
  const der = publicKey.export({ type: "spki", format: "der" });
  return `${prefix}${crypto.createHash("sha256").update(der).digest("hex")}`;
}

function readPrivateKey(file) {
  const key = crypto.createPrivateKey(readText(file));
  if (key.asymmetricKeyType !== "ed25519") {
    throw new Error(`signing key must be Ed25519, got ${key.asymmetricKeyType}`);
  }
  return key;
}

function readPublicKey(file) {
  const key = crypto.createPublicKey(readText(file));
  if (key.asymmetricKeyType !== "ed25519") {
    throw new Error(`verification key must be Ed25519, got ${key.asymmetricKeyType}`);
  }
  return key;
}

function dssePae(payloadType, payload) {
  const type = Buffer.from(payloadType, "utf8");
  return Buffer.concat([
    Buffer.from(`DSSEv1 ${type.length} `, "utf8"),
    type,
    Buffer.from(` ${payload.length} `, "utf8"),
    payload,
  ]);
}

function subjectList(dir, policy, statementPath) {
  const excluded = new Set(policy.artifacts.auxiliaryFiles.map(toPosix));
  if (isInside(dir, statementPath)) {
    excluded.add(toPosix(path.relative(dir, statementPath)));
  }
  const files = walkFiles(dir).filter((rel) => !excluded.has(toPosix(rel)));
  if (files.length === 0 && policy.artifacts.requireAtLeastOneSubject) {
    throw new Error(`no artifacts found in ${dir}`);
  }
  const subjects = files.map((rel) => ({
    name: toPosix(rel),
    digest: { [policy.statement.digestAlgorithm]: sha256File(path.join(dir, rel)) },
  }));
  const names = new Set();
  for (const subject of subjects) {
    if (names.has(subject.name)) {
      throw new Error(`duplicate subject: ${subject.name}`);
    }
    names.add(subject.name);
  }
  return subjects;
}

function createStatement(options, loaded) {
  const dir = path.resolve(options.dir);
  if (!fs.existsSync(dir) || !fs.statSync(dir).isDirectory()) {
    throw new Error(`artifact directory not found: ${dir}`);
  }
  const version = options.version ?? readJson(path.join(REPO_ROOT, "package.json")).version;
  if (typeof version !== "string" || version.length === 0) {
    throw new Error("version is required");
  }
  if (options.tag !== undefined && options.tag !== null && options.tag !== "") {
    if (options.tag !== `v${version}`) {
      throw new Error(`tag ${options.tag} does not match version v${version}`);
    }
  }
  const commit =
    options.commit ??
    (() => {
      try {
        return git(["rev-parse", "HEAD"]);
      } catch {
        throw new Error("--commit is required when git metadata is unavailable");
      }
    })();
  if (!COMMIT_RE.test(commit)) {
    throw new Error("commit must be a full 40-character git object id");
  }

  const startedAt = parseIsoDate(options.startedOn ?? nowIso(), "--started-on");
  const finishedAt = parseIsoDate(options.finishedOn ?? nowIso(), "--finished-on");
  if (finishedAt.getTime() < startedAt.getTime()) {
    throw new Error("--finished-on must not be earlier than --started-on");
  }

  const out = path.resolve(options.out ?? path.join(dir, "provenance.intoto.json"));
  const subjects = subjectList(dir, loaded, out);
  const statement = {
    _type: loaded.statement.type,
    subject: subjects,
    predicateType: loaded.statement.predicateType,
    predicate: {
      buildDefinition: {
        buildType: loaded.statement.buildType,
        externalParameters: {
          version,
          tag: options.tag || null,
          commit,
        },
        internalParameters: {
          workflow: options.workflow ?? "local",
          runId: options.runId ?? "local",
          builder: options.builder ?? "mail-fabric-local",
          nodeVersion: process.version,
        },
        resolvedDependencies: [
          {
            uri: repoUri(),
            digest: { gitCommit: commit },
          },
        ],
      },
      runDetails: {
        builder: { id: options.builder ?? "mail-fabric-local" },
        metadata: {
          invocationId: options.runId ?? "local",
          startedOn: startedAt.toISOString(),
          finishedOn: finishedAt.toISOString(),
        },
      },
    },
  };

  const payload = Buffer.from(`${JSON.stringify(statement, null, 2)}\n`, "utf8");
  writeText(out, payload.toString("utf8"));
  return {
    out,
    statement,
    bytes: payload.length,
    subjects: subjects.length,
    policy: repoRelative(loaded.path),
  };
}

function statementShapeErrors(statement, loaded) {
  const errors = [];
  if (statement === null || typeof statement !== "object") {
    return ["statement must be a JSON object"];
  }
  if (statement._type !== loaded.statement.type) {
    errors.push(`statement type ${statement._type} != ${loaded.statement.type}`);
  }
  if (statement.predicateType !== loaded.statement.predicateType) {
    errors.push(
      `predicate type ${statement.predicateType} != ${loaded.statement.predicateType}`
    );
  }
  const external = statement.predicate?.buildDefinition?.externalParameters ?? {};
  if (typeof external.commit !== "string" || !COMMIT_RE.test(external.commit)) {
    errors.push("statement is missing a valid buildDefinition.externalParameters.commit");
  }
  if (typeof external.version !== "string" || external.version.length === 0) {
    errors.push("statement is missing buildDefinition.externalParameters.version");
  }
  if (!Array.isArray(statement.subject) || statement.subject.length === 0) {
    errors.push("statement.subject must be a non-empty array");
  }
  return errors;
}

function assertPrivateKeyAllowed(keyPath, options, loaded) {
  const keyRel = toPosix(path.relative(REPO_ROOT, keyPath));
  const inside = isInside(REPO_ROOT, keyPath);
  let tracked = false;
  if (inside) {
    try {
      git(["ls-files", "--error-unmatch", keyRel]);
      tracked = true;
    } catch {
      tracked = false;
    }
  }
  if (tracked) {
    throw new Error(
      "refusing to use a private key tracked by git; production keys must come from a secret/KMS"
    );
  }
  if (inside && !options.testKey) {
    throw new Error(
      "refusing to use a key inside the repository; use --test-key for a local test key"
    );
  }
  if (options.testKey) {
    if (!loaded.testKey.allowed) {
      throw new Error("policy forbids test keys");
    }
    if (!globToRegExp(loaded.testKey.filenamePattern).test(path.basename(keyPath))) {
      throw new Error(
        `test key file name must match policy pattern ${loaded.testKey.filenamePattern}`
      );
    }
  }
}

function signStatement(options, loaded) {
  const statementPath = path.resolve(options.statement);
  if (!fs.existsSync(statementPath)) {
    throw new Error(`statement not found: ${statementPath}`);
  }
  if (!/\.json$/i.test(statementPath)) {
    throw new Error("statement must be a .json file");
  }
  const keyPath = path.resolve(options.key);
  if (!fs.existsSync(keyPath)) {
    throw new Error(`signing key not found: ${keyPath}`);
  }

  assertPrivateKeyAllowed(keyPath, options, loaded);

  const privateKey = readPrivateKey(keyPath);
  const publicKey = crypto.createPublicKey(privateKey);
  const keyid = publicKeyId(publicKey, loaded.signature.keyIdPrefix);
  const payloadType = loaded.signature.payloadType;
  const payload = fs.readFileSync(statementPath);
  let statement;
  try {
    statement = JSON.parse(payload.toString("utf8"));
  } catch (error) {
    throw new Error(`statement is not valid JSON: ${error.message}`);
  }
  const shapeErrors = statementShapeErrors(statement, loaded);
  if (shapeErrors.length > 0) {
    throw new Error(`refusing to sign a non-conforming statement: ${shapeErrors.join("; ")}`);
  }
  const signature = crypto.sign(null, dssePae(payloadType, payload), privateKey);
  const envelope = {
    payloadType,
    payload: payload.toString("base64"),
    signatures: [{ keyid, sig: signature.toString("base64") }],
  };
  const out = path.resolve(
    options.out ?? path.join(path.dirname(statementPath), "provenance.dsse.json")
  );
  writeText(out, `${JSON.stringify(envelope, null, 2)}\n`);
  return {
    out,
    keyId: keyid,
    payloadBytes: payload.length,
    policy: repoRelative(loaded.path),
  };
}

function exportPublicKey(options, loaded) {
  if (options.key === undefined) {
    throw new Error("export-public requires --key");
  }
  if (options.out === undefined) {
    throw new Error("export-public requires --out");
  }
  const keyPath = path.resolve(options.key);
  if (!fs.existsSync(keyPath)) {
    throw new Error(`private key not found: ${keyPath}`);
  }
  assertPrivateKeyAllowed(keyPath, options, loaded);

  const privateKey = readPrivateKey(keyPath);
  const publicKey = crypto.createPublicKey(privateKey);
  const out = path.resolve(options.out);
  let writesPolicyPath = false;
  if (isInside(REPO_ROOT, out)) {
    const rel = toPosix(path.relative(REPO_ROOT, out));
    if (rel !== loaded.releaseKey.publicKeyPath) {
      throw new Error(
        `refusing to write a public key to ${rel}; policy expects ${loaded.releaseKey.publicKeyPath}`
      );
    }
    writesPolicyPath = true;
  }
  const keyId = publicKeyId(publicKey, loaded.signature.keyIdPrefix);
  // Pin the policy key id only when exporting the committed trust anchor. A
  // disposable test key exported to a temporary path must still be usable for
  // local verification even after the production key id is pinned.
  if (
    writesPolicyPath &&
    loaded.releaseKey.keyId !== null &&
    keyId !== loaded.releaseKey.keyId
  ) {
    throw new Error(
      `public key id ${keyId} does not match policy releaseKey.keyId ${loaded.releaseKey.keyId}`
    );
  }
  writeText(out, publicKey.export({ type: "spki", format: "pem" }).toString());
  return {
    out,
    keyId,
    policy: repoRelative(loaded.path),
    privateKeyPrinted: false,
  };
}

function verifyStatement(options, loaded) {
  const statementPath = path.resolve(options.statement);
  if (!fs.existsSync(statementPath)) {
    throw new Error(`statement not found: ${statementPath}`);
  }
  const statementBytes = fs.readFileSync(statementPath);
  let statement;
  try {
    statement = JSON.parse(statementBytes.toString("utf8"));
  } catch (error) {
    return {
      ok: false,
      errors: [`statement is not valid JSON: ${error.message}`],
    };
  }

  const errors = [];
  if (options.publicRelease && options.key !== undefined) {
    throw new Error(
      "--public-release cannot be used with --key; pass --public-key or use the committed release key"
    );
  }

  // Resolve the verification key before the signature check so a missing
  // release key is a normal fail (exit 1 with a report), not an I/O crash.
  let publicKeyPath = null;
  let publicKeyIsPrivate = false;
  if (options.publicKey !== undefined) {
    publicKeyPath = path.resolve(options.publicKey);
  } else if (options.publicRelease) {
    publicKeyPath = path.join(REPO_ROOT, loaded.releaseKey.publicKeyPath);
  } else if (options.key !== undefined) {
    publicKeyPath = path.resolve(options.key);
    publicKeyIsPrivate = true;
  }
  const usingPolicyKey =
    options.publicRelease && options.publicKey === undefined;
  if (publicKeyPath !== null && !fs.existsSync(publicKeyPath)) {
    errors.push(
      usingPolicyKey
        ? `release public key not found: ${loaded.releaseKey.publicKeyPath}`
        : `verification key not found: ${publicKeyPath}`
    );
  }

  if (statement._type !== loaded.statement.type) {
    errors.push(`statement type ${statement._type} != ${loaded.statement.type}`);
  }
  if (statement.predicateType !== loaded.statement.predicateType) {
    errors.push(
      `predicate type ${statement.predicateType} != ${loaded.statement.predicateType}`
    );
  }
  const external = statement.predicate?.buildDefinition?.externalParameters ?? {};
  if (typeof external.commit !== "string" || !COMMIT_RE.test(external.commit)) {
    errors.push("statement is missing a valid buildDefinition.externalParameters.commit");
  }
  if (typeof external.version !== "string" || external.version.length === 0) {
    errors.push("statement is missing buildDefinition.externalParameters.version");
  }
  if (!Array.isArray(statement.subject)) {
    errors.push("statement.subject must be an array");
    return { ok: false, errors };
  }

  const dir = options.dir === undefined ? null : path.resolve(options.dir);
  const checked = [];
  if (dir !== null) {
    if (!fs.existsSync(dir) || !fs.statSync(dir).isDirectory()) {
      throw new Error(`artifact directory not found: ${dir}`);
    }
    const seen = new Set();
    for (const subject of statement.subject) {
      if (
        typeof subject?.name !== "string" ||
        typeof subject?.digest?.[loaded.statement.digestAlgorithm] !== "string"
      ) {
        errors.push("statement has a malformed subject entry");
        continue;
      }
      if (seen.has(subject.name)) {
        errors.push(`duplicate subject: ${subject.name}`);
        continue;
      }
      seen.add(subject.name);
      const artifact = path.join(dir, subject.name);
      if (!fs.existsSync(artifact)) {
        errors.push(`missing artifact: ${subject.name}`);
        continue;
      }
      const actual = sha256File(artifact);
      checked.push(subject.name);
      if (actual !== subject.digest[loaded.statement.digestAlgorithm]) {
        errors.push(`changed artifact: ${subject.name}`);
      }
    }

    const auxiliary = new Set(
      loaded.artifacts.auxiliaryFiles.map((entry) => toPosix(entry))
    );
    auxiliary.add("provenance.intoto.json");
    auxiliary.add("provenance.dsse.json");
    if (options.out !== undefined && isInside(dir, options.out)) {
      auxiliary.add(toPosix(path.relative(dir, path.resolve(options.out))));
    }
    const actualFiles = walkFiles(dir).map(toPosix);
    for (const rel of actualFiles) {
      if (!seen.has(rel) && !auxiliary.has(rel)) {
        errors.push(`unlisted artifact: ${rel}`);
      }
    }
    for (const subject of statement.subject) {
      if (
        typeof subject?.name === "string" &&
        !actualFiles.includes(toPosix(subject.name))
      ) {
        errors.push(`subject not present in directory: ${subject.name}`);
      }
    }
  }

  let signatureResult = { present: false, verified: false };
  const signaturePath =
    options.signature ??
    (fs.existsSync(path.join(path.dirname(statementPath), "provenance.dsse.json"))
      ? path.join(path.dirname(statementPath), "provenance.dsse.json")
      : null);
  if (signaturePath !== null && signaturePath !== undefined) {
    if (!fs.existsSync(signaturePath)) {
      errors.push(`signature not found: ${signaturePath}`);
    } else {
      const envelope = readJson(signaturePath);
      signatureResult = { present: true, verified: false, keyId: null };
      if (envelope.payloadType !== loaded.signature.payloadType) {
        errors.push(
          `signature payload type ${envelope.payloadType} != ${loaded.signature.payloadType}`
        );
      }
      if (!Array.isArray(envelope.signatures) || envelope.signatures.length === 0) {
        errors.push("signature envelope has no signatures");
      } else {
        const payload = Buffer.from(String(envelope.payload ?? ""), "base64");
        if (!payload.equals(statementBytes)) {
          errors.push("signature payload does not match the statement file");
        }
        let publicKey = null;
        if (publicKeyPath !== null && fs.existsSync(publicKeyPath)) {
          publicKey = publicKeyIsPrivate
            ? crypto.createPublicKey(readPrivateKey(publicKeyPath))
            : readPublicKey(publicKeyPath);
        }
        if (publicKey === null) {
          errors.push("--public-key or --key is required when a signature is present");
        } else {
          const expectedKeyId = publicKeyId(
            publicKey,
            loaded.signature.keyIdPrefix
          );
          if (
            usingPolicyKey &&
            loaded.releaseKey.keyId !== null &&
            expectedKeyId !== loaded.releaseKey.keyId
          ) {
            errors.push(
              `release key id ${expectedKeyId} != policy releaseKey.keyId ${loaded.releaseKey.keyId}`
            );
          }
          for (const entry of envelope.signatures) {
            if (entry.keyid !== expectedKeyId) {
              errors.push(`signature key id ${entry.keyid} != ${expectedKeyId}`);
              continue;
            }
            const valid = crypto.verify(
              null,
              dssePae(envelope.payloadType, payload),
              publicKey,
              Buffer.from(String(entry.sig ?? ""), "base64")
            );
            if (!valid) {
              errors.push("DSSE signature verification failed");
              continue;
            }
            signatureResult = {
              present: true,
              verified: true,
              keyId: entry.keyid,
            };
          }
        }
      }
    }
  } else if (options.requireSignature) {
    errors.push("a signature is required but no signature file was supplied");
  }

  const ok = errors.length === 0;
  return {
    ok,
    errors,
    signature: signatureResult,
    artifacts: { directory: dir === null ? null : repoRelative(dir), checked },
    subjects: statement.subject.length,
    policy: repoRelative(loaded.path),
  };
}

function generateKey(options, loaded) {
  const outDir = path.resolve(options.out);
  if (isInside(REPO_ROOT, outDir) && !options.allowRepoTestKey) {
    throw new Error(
      "refusing to generate a private test key inside the repository; pass --allow-repo-test-key only for a disposable local demo"
    );
  }
  const privatePath = path.join(outDir, "provenance-test-key.pem");
  const publicPath = path.join(outDir, "provenance-test-key.pub.pem");
  if (!options.force && (fs.existsSync(privatePath) || fs.existsSync(publicPath))) {
    throw new Error(`key file already exists under ${outDir}; pass --force to overwrite`);
  }
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
  fs.mkdirSync(outDir, { recursive: true });
  writeText(
    privatePath,
    privateKey.export({ type: "pkcs8", format: "pem" }).toString()
  );
  writeText(
    publicPath,
    publicKey.export({ type: "spki", format: "pem" }).toString()
  );
  try {
    fs.chmodSync(privatePath, 0o600);
  } catch {
    // Windows does not map POSIX modes; the directory ACL is authoritative.
  }
  return {
    privateKey: privatePath,
    publicKey: publicPath,
    keyId: publicKeyId(publicKey, loaded.signature.keyIdPrefix),
    warning: "TEST KEY ONLY - do not use for a release signature",
  };
}

function printJson(value) {
  console.log(JSON.stringify(value, null, 2));
}

function main(argv) {
  const [command, ...rest] = argv;
  if (!command || command === "--help" || command === "-h") {
    console.log(
      "Usage: node scripts/release/provenance.mjs " +
        "<create|sign|verify|generate-key|export-public|keyid|public-key-path> [options]"
    );
    return 0;
  }
  const opts = parseArgs(rest, {
    defaults: {
      policy: DEFAULT_POLICY,
      json: false,
      help: false,
      requireSignature: false,
      publicRelease: false,
      testKey: false,
      force: false,
      allowRepoTestKey: false,
    },
    flags: {
      "--json": "json",
      "--require-signature": "requireSignature",
      "--public-release": "publicRelease",
      "--test-key": "testKey",
      "--force": "force",
      "--allow-repo-test-key": "allowRepoTestKey",
    },
    values: {
      "--policy": "policy",
      "--dir": "dir",
      "--version": "version",
      "--tag": "tag",
      "--commit": "commit",
      "--workflow": "workflow",
      "--run-id": "runId",
      "--builder": "builder",
      "--started-on": "startedOn",
      "--finished-on": "finishedOn",
      "--out": "out",
      "--statement": "statement",
      "--signature": "signature",
      "--key": "key",
      "--public-key": "publicKey",
    },
  });
  if (opts.help) return 0;
  const loaded = loadPolicy(opts.policy);

  if (command === "create") {
    if (opts.dir === undefined) throw new Error("create requires --dir");
    const result = createStatement(opts, loaded);
    if (opts.json) printJson(result);
    else {
      console.log("mail-fabric artifact provenance");
      console.log(`artifacts: ${result.subjects}`);
      console.log(`statement: ${repoRelative(result.out)}`);
      console.log(`policy: ${result.policy}`);
      console.log("signature: NOT_SIGNED (run the sign command)");
      console.log("result: PASS");
    }
    return 0;
  }

  if (command === "sign") {
    if (opts.statement === undefined) throw new Error("sign requires --statement");
    if (opts.key === undefined) throw new Error("sign requires --key");
    const result = signStatement(opts, loaded);
    if (opts.json) printJson(result);
    else {
      console.log("mail-fabric provenance signature");
      console.log(`statement: ${repoRelative(path.resolve(opts.statement))}`);
      console.log(`envelope: ${repoRelative(result.out)}`);
      console.log(`key id: ${result.keyId}`);
      if (opts.testKey) console.log("warning: TEST KEY ONLY - not a release signature");
      console.log("result: PASS");
    }
    return 0;
  }

  if (command === "verify") {
    if (opts.statement === undefined) throw new Error("verify requires --statement");
    if (opts.publicRelease) {
      // A public release is signed unconditionally; the policy gate below is
      // validated as true, and no flag combination can turn this back off.
      opts.requireSignature = true;
    }
    const result = verifyStatement(opts, loaded);
    const report = {
      result: result.ok ? "pass" : "fail",
      checkedAt: nowIso(),
      statement: repoRelative(path.resolve(opts.statement)),
      ...result,
    };
    if (opts.out !== undefined) {
      writeText(path.resolve(opts.out), `${JSON.stringify(report, null, 2)}\n`);
    }
    if (opts.json) printJson(report);
    else {
      console.log("mail-fabric artifact provenance verification");
      console.log(`statement: ${repoRelative(path.resolve(opts.statement))}`);
      console.log(`subjects: ${result.subjects}`);
      console.log(
        `signature: ${
          result.signature.present
            ? result.signature.verified
              ? "VERIFIED"
              : "INVALID"
            : opts.requireSignature
              ? "MISSING (required)"
              : "NOT_PRESENT (not a signed release)"
        }`
      );
      if (!result.ok) {
        for (const error of result.errors) console.log(`FAIL  ${error}`);
      }
      console.log(`result: ${result.ok ? "PASS" : "FAIL"}`);
    }
    return result.ok ? 0 : 1;
  }

  if (command === "public-key-path") {
    console.log(loaded.releaseKey.publicKeyPath);
    return 0;
  }

  if (command === "export-public") {
    const result = exportPublicKey(opts, loaded);
    if (opts.json) printJson(result);
    else {
      console.log("mail-fabric release verification public key");
      console.log(`public key: ${repoRelative(result.out)}`);
      console.log(`key id: ${result.keyId}`);
      console.log("private key: not printed");
      console.log("result: PASS");
    }
    return 0;
  }

  if (command === "generate-key") {
    if (opts.out === undefined) throw new Error("generate-key requires --out");
    const result = generateKey(opts, loaded);
    if (opts.json) printJson(result);
    else {
      console.log("mail-fabric local provenance TEST KEY");
      console.log(`private key: ${result.privateKey}`);
      console.log(`public key: ${result.publicKey}`);
      console.log(`key id: ${result.keyId}`);
      console.log(`warning: ${result.warning}`);
      console.log("result: PASS");
    }
    return 0;
  }

  if (command === "keyid") {
    const keyFile = opts.publicKey ?? opts.key;
    if (keyFile === undefined) throw new Error("keyid requires --public-key or --key");
    const key = opts.publicKey
      ? readPublicKey(path.resolve(keyFile))
      : crypto.createPublicKey(readPrivateKey(path.resolve(keyFile)));
    const keyid = publicKeyId(key, loaded.signature.keyIdPrefix);
    if (opts.json) printJson({ keyId: keyid });
    else console.log(keyid);
    return 0;
  }

  throw new Error(`unknown command: ${command}`);
}

const invokedDirectly =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(SCRIPT_PATH);

if (invokedDirectly) {
  try {
    process.exitCode = main(process.argv.slice(2));
  } catch (error) {
    console.error(`error: ${error.message}`);
    process.exitCode = 2;
  }
}

export {
  createStatement,
  dssePae,
  exportPublicKey,
  generateKey,
  loadPolicy,
  publicKeyId,
  signStatement,
  verifyStatement,
};
