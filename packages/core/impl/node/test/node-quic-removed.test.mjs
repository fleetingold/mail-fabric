// Regression guard for the 2026-12-13 Node QUIC supply-chain decision.
//
// Node QUIC is NOT_IMPLEMENTED for the default transport. The optional
// @matrixai/quic 2.0.9 native binding was removed after review because it
// ships an unsigned prebuilt binary built from quiche 0.18.0 / ring 0.16.20
// (known, unpatchable-by-consumer advisories), has no npm provenance, and had
// no upstream release for 625 days. Reintroducing it requires a new decision
// recorded in docs/node-quic-supply-chain-review-20261213.md.
//
// Nothing here imports a QUIC package: the default path must stay free of the
// native binding.

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { parseEndpoint } from "../src/transport/endpoints.mjs";
import { TransportNotImplementedError } from "../src/transport/bindings.mjs";
import { transportStatus } from "../src/transport/status.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "../../../../..");
const readJson = (rel) => JSON.parse(fs.readFileSync(path.join(root, rel), "utf8"));

test("Node QUIC optional dependencies stay removed", () => {
  const pkg = readJson("package.json");
  const optional = pkg.optionalDependencies ?? {};
  assert.equal(optional["@matrixai/quic"], undefined);
  assert.equal(optional["@matrixai/quic-win32-x64"], undefined);
  assert.equal(pkg.scripts["test:quic-gate"], undefined);
  assert.equal(pkg.scripts["e2e:quic"], undefined);
  assert.equal(pkg.scripts["interop:quic-go"], undefined);

  const lockText = fs.readFileSync(path.join(root, "package-lock.json"), "utf8");
  assert.doesNotMatch(lockText, /@matrixai\/quic/);
});

test("Node QUIC feature, harnesses and old doc stay deleted", () => {
  const removed = [
    "packages/core/impl/node/src/transport/quic-feature.mjs",
    "packages/core/impl/node/test/quic-feature.test.mjs",
    "packages/core/impl/node/test/quic-e2e.mjs",
    "packages/core/impl/node/test/quic-go-interop.mjs",
    "packages/core/impl/node/test/quic-go-interop",
    "docs/node-quic-20261213.md",
  ];
  for (const rel of removed) {
    assert.equal(fs.existsSync(path.join(root, rel)), false, `${rel} must stay removed`);
  }
  assert.equal(
    fs.existsSync(path.join(root, "docs/node-quic-supply-chain-review-20261213.md")),
    true,
    "the removal decision record must stay in the repo",
  );
});

test("default transport still refuses quic:// with E_UNSUPPORTED", () => {
  assert.throws(
    () => parseEndpoint("quic://127.0.0.1:1"),
    (err) => err instanceof TransportNotImplementedError && err.binding === "quic",
  );
  const status = transportStatus();
  assert.equal(status.bindings.quic.status, "NOT_IMPLEMENTED");
  assert.equal(status.bindings.quic.skeleton, true);
});
