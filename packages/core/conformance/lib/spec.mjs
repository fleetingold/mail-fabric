// Spec loading and the language-neutral L0 static lint.

import fs from "node:fs";
import path from "node:path";
import { canonicalize } from "./canonical-json.mjs";
import { SchemaValidator } from "./schema-validator.mjs";
import { SpecSemantics, parseAddress } from "./semantics.mjs";

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

export function loadSpec(specDir) {
  const errors = readJson(path.join(specDir, "errors.v0.json"));
  const schemaDir = path.join(specDir, "schemas");
  const vectorDir = path.join(specDir, "vectors");
  const vectors = {
    canonicalJson: readJson(path.join(vectorDir, "canonical-json.v0.json")),
    address: readJson(path.join(vectorDir, "address.v0.json")),
    envelope: readJson(path.join(vectorDir, "envelope.v0.json")),
    ack: readJson(path.join(vectorDir, "ack.v0.json")),
    error: readJson(path.join(vectorDir, "error.v0.json")),
    sakCert: readJson(path.join(vectorDir, "sak-cert.v0.json")),
    dedup: readJson(path.join(vectorDir, "dedup.v0.json")),
    boundary: readJson(path.join(vectorDir, "boundary.v0.json")),
  };
  for (const [name, vector] of Object.entries(vectors)) {
    if (vector.version !== 0) {
      throw new Error(`vector ${name} has unsupported version ${vector.version}`);
    }
  }
  return {
    specDir,
    schemaDir,
    errors,
    vectors,
    semantics: new SpecSemantics({ schemaDir, errors }),
    schemaValidator: new SchemaValidator(schemaDir),
  };
}

function check(id, ok, detail = "") {
  return { id, ok: Boolean(ok), detail };
}

function compareExpectation(actual, expected) {
  if (expected.valid !== undefined && actual.valid !== expected.valid) {
    return `valid: expected ${expected.valid}, got ${actual.valid} (${actual.code ?? "ok"} ${actual.path ?? ""})`;
  }
  if (expected.code !== undefined && actual.code !== expected.code) {
    return `code: expected ${expected.code}, got ${actual.code ?? "none"}`;
  }
  if (expected.path !== undefined && expected.path !== null) {
    const p = actual.path ?? "";
    if (p !== expected.path && !p.startsWith(`${expected.path}/`)) {
      return `path: expected ${expected.path}, got ${p || "<root>"}`;
    }
  }
  return null;
}

export function lintSpec(spec) {
  const checks = [];
  const { errors, vectors, semantics, schemaValidator } = spec;

  checks.push(check("spec.vector-kinds", ["canonical-json", "address", "envelope", "ack", "error", "sak-cert", "dedup", "boundary"].every((k) => Object.values(vectors).some((v) => v.kind === k)), "all vector kinds present"));

  // Error table invariants.
  const codes = errors.codes.map((e) => e.code);
  const nums = errors.codes.map((e) => e.num);
  checks.push(check("errors.unique-codes", new Set(codes).size === codes.length, `${codes.length} codes`));
  checks.push(check("errors.unique-nums", new Set(nums).size === nums.length, `${nums.length} numbers`));
  checks.push(check("errors.num-ranges", errors.codes.every((e) => Number.isInteger(e.num) && e.num >= 1000 && e.num < 6000), "all nums in 1000..5999"));
  checks.push(check("errors.retryable-shape", errors.codes.every((e) => typeof e.retryable === "boolean" && typeof e.terminal === "boolean"), "retryable/terminal are booleans"));
  checks.push(check("errors.terminal-vs-retryable", errors.codes.every((e) => !(e.retryable && e.terminal)), "no code is both retryable and terminal"));
  checks.push(check("errors.messages", errors.codes.every((e) => typeof e.message === "string" && e.message.length > 0), "all messages non-empty"));
  const dup = errors.codes.find((e) => e.code === "E_DUPLICATE");
  checks.push(check("errors.duplicate-informational", Boolean(dup && dup.informational === true && dup.retryable === false), "E_DUPLICATE is informational"));
  checks.push(check("errors.known-expected-codes", [...new Set([
    ...vectors.envelope.cases.map((c) => c.expect.code),
    ...vectors.ack.cases.map((c) => c.expect.code),
    ...vectors.error.cases.map((c) => c.expect.code),
  ].filter(Boolean))].every((code) => codes.includes(code)), "every expected error code exists in the table"));

  // Schemas load.
  for (const schema of ["envelope.v0.schema.json", "ack.v0.schema.json", "receipt.v0.schema.json", "error.v0.schema.json", "manifest.v0.schema.json", "sak-cert.v0.schema.json", "boundary-config.v0.schema.json"]) {
    try {
      const doc = schemaValidator.load(schema);
      checks.push(check(`schema.load.${schema}`, doc && typeof doc === "object", "loaded"));
    } catch (err) {
      checks.push(check(`schema.load.${schema}`, false, String(err.message)));
    }
  }

  // Canonical JSON.
  for (const c of vectors.canonicalJson.cases) {
    let actual;
    try {
      actual = canonicalize(c.value);
    } catch (err) {
      checks.push(check(`canonical.${c.name}`, false, String(err.message)));
      continue;
    }
    checks.push(check(`canonical.${c.name}`, actual === c.canonical, actual === c.canonical ? "" : `got ${actual}`));
  }

  // Addresses.
  for (const c of vectors.address.cases) {
    const actual = parseAddress(c.input);
    if (c.expect.valid) {
      const diffs = [];
      if (!actual.valid) diffs.push(actual.message ?? actual.code);
      for (const key of ["scope", "realm", "kind", "name"]) {
        if (actual.valid && actual[key] !== c.expect[key]) diffs.push(`${key}: expected ${c.expect[key]}, got ${actual[key]}`);
      }
      checks.push(check(`address.${c.name}`, diffs.length === 0, diffs.join("; ")));
    } else {
      const diff = compareExpectation(actual, c.expect);
      checks.push(check(`address.${c.name}`, diff === null, diff ?? ""));
    }
  }

  // Envelopes.
  for (const c of vectors.envelope.cases) {
    const actual = semantics.validateEnvelope(c.value);
    const diff = compareExpectation(actual, c.expect);
    checks.push(check(`envelope.${c.name}`, diff === null, diff ?? (actual.valid ? "" : actual.message ?? "")));
  }

  // Acks.
  for (const c of vectors.ack.cases) {
    const actual = semantics.validateAck(c.value);
    const diff = compareExpectation(actual, c.expect);
    checks.push(check(`ack.${c.name}`, diff === null, diff ?? (actual.valid ? "" : actual.message ?? "")));
  }

  // Errors.
  for (const c of vectors.error.cases) {
    const actual = semantics.validateError(c.value);
    const diff = compareExpectation(actual, c.expect);
    checks.push(check(`error.${c.name}`, diff === null, diff ?? (actual.valid ? "" : actual.message ?? "")));
  }

  // SAK certificates.
  for (const c of vectors.sakCert.cases) {
    const actual = semantics.validateSakCert(c.value);
    const diff = compareExpectation(actual, c.expect);
    checks.push(check(`sak-cert.${c.name}`, diff === null, diff ?? (actual.valid ? "" : actual.message ?? "")));
  }

  // Dedup key derivation.
  for (const c of vectors.dedup.cases) {
    const actual = semantics.dedupKey(c.origin_realm, c.msg_id);
    if (c.expect.valid) {
      checks.push(check(`dedup.${c.name}`, actual.valid && actual.key === c.expect.key, actual.valid ? (actual.key === c.expect.key ? "" : `got ${actual.key}`) : actual.message));
    } else {
      const diff = compareExpectation(actual, c.expect);
      checks.push(check(`dedup.${c.name}`, diff === null, diff ?? ""));
    }
  }
  for (const c of vectors.dedup.decision_cases) {
    const actual = semantics.decideDuplicate(c.first, c.second);
    checks.push(check(`dedup.decision.${c.name}`, actual.valid && actual.decision === c.expect, actual.valid ? (actual.decision === c.expect ? "" : `got ${actual.decision}`) : actual.message));
  }

  // Boundary config schemas: policy cases must be schema-valid, schema cases invalid.
  for (const c of vectors.boundary.cases) {
    const actual = schemaValidator.validate("boundary-config.v0.schema.json", c.config);
    checks.push(check(`boundary.schema.${c.name}`, actual.valid, actual.valid ? "" : actual.errors[0]?.message ?? "invalid"));
  }
  for (const c of vectors.boundary.schema_cases) {
    const actual = schemaValidator.validate("boundary-config.v0.schema.json", c.config);
    checks.push(check(`boundary.schema-invalid.${c.name}`, !actual.valid, actual.valid ? "config unexpectedly valid" : ""));
  }

  return checks;
}

export function summarizeChecks(checks) {
  const failed = checks.filter((c) => !c.ok);
  return {
    ok: failed.length === 0,
    total: checks.length,
    passed: checks.length - failed.length,
    failed: failed.length,
    failures: failed,
  };
}
