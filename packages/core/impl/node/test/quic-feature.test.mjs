// Default-safe tests for the optional Node QUIC feature gate. These tests
// never import @matrixai/quic: the disabled path must fail closed before any
// dynamic import, and the default transport parser must keep refusing quic://.
// The opt-in E2E harnesses (quic-e2e.mjs, quic-go-interop.mjs) run separately.

import test from "node:test";
import assert from "node:assert/strict";
import {
  featureRequested,
  loadQuicRuntime,
  quicFeatureFacts,
  QuicFeatureError,
  QUIC_FEATURE_ENV,
  QUIC_PACKAGE_VERSION,
} from "../src/transport/quic-feature.mjs";
import { parseEndpoint } from "../src/transport/endpoints.mjs";
import { TransportNotImplementedError } from "../src/transport/bindings.mjs";

const CLEAN_ENV = {};

test("QUIC gate is off by default and needs an explicit feature request", () => {
  assert.equal(featureRequested({ argv: [], env: CLEAN_ENV }), false);
  assert.equal(featureRequested({ argv: ["transport-status"], env: CLEAN_ENV }), false);
  assert.equal(featureRequested({ argv: [], env: { [QUIC_FEATURE_ENV]: "0" } }), false);
  assert.equal(featureRequested({ argv: [], env: { [QUIC_FEATURE_ENV]: "true" } }), false);
});

test("QUIC gate accepts env=1 and --features quic forms", () => {
  assert.equal(featureRequested({ argv: [], env: { [QUIC_FEATURE_ENV]: "1" } }), true);
  assert.equal(featureRequested({ argv: ["--features", "quic"], env: CLEAN_ENV }), true);
  assert.equal(featureRequested({ argv: ["--features=quic"], env: CLEAN_ENV }), true);
  assert.equal(featureRequested({ argv: ["--features", "tls,quic"], env: CLEAN_ENV }), true);
  assert.equal(featureRequested({ argv: ["--features", "tls"], env: CLEAN_ENV }), false);
  assert.equal(featureRequested({ argv: ["--features"], env: CLEAN_ENV }), false);
});

test("loading the QUIC runtime without the gate fails closed with E_UNSUPPORTED", async () => {
  await assert.rejects(
    loadQuicRuntime({ argv: [], env: CLEAN_ENV }),
    (err) =>
      err instanceof QuicFeatureError &&
      err instanceof TransportNotImplementedError &&
      err.code === "E_UNSUPPORTED" &&
      err.exitCode === 3 &&
      err.binding === "quic"
  );
});

test("default transport still refuses quic:// with E_UNSUPPORTED", () => {
  for (const endpoint of ["quic://127.0.0.1:4433", "quic://example"]) {
    assert.throws(
      () => parseEndpoint(endpoint),
      (err) => err instanceof TransportNotImplementedError && err.code === "E_UNSUPPORTED" && err.binding === "quic"
    );
  }
});

test("feature facts pin the optional package versions and platform", () => {
  const facts = quicFeatureFacts({ argv: [], env: CLEAN_ENV });
  assert.equal(facts.enabled, false);
  assert.equal(facts.package, "@matrixai/quic");
  assert.equal(facts.version, QUIC_PACKAGE_VERSION);
  assert.match(facts.version, /^\d+\.\d+\.\d+$/);
  assert.equal(facts.exercised_platform, "win32-x64");
  assert.equal(facts.production, false);
});
