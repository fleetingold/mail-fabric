import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { checkBoundary, formatReport } from "../bin/mf-boundary-check.mjs";

const CLI = path.resolve(import.meta.dirname, "..", "bin", "mf-boundary-check.mjs");
const REPO_ROOT = path.resolve(import.meta.dirname, "..", "..");

function writeFixture(files) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "mf-boundary-"));
  try {
    for (const [rel, content] of Object.entries(files)) {
      const absolute = path.join(root, rel);
      fs.mkdirSync(path.dirname(absolute), { recursive: true });
      fs.writeFileSync(absolute, content, "utf8");
    }
    return root;
  } catch (err) {
    fs.rmSync(root, { recursive: true, force: true });
    throw err;
  }
}

function withFixture(files, fn) {
  const root = writeFixture(files);
  try {
    return fn(root);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

function runCli(root) {
  const result = spawnSync(process.execPath, [CLI, "--root", root, "--json"], {
    encoding: "utf8",
  });
  let json = null;
  try {
    json = JSON.parse(result.stdout);
  } catch {
    // leave null for a clear assertion failure
  }
  return { ...result, json };
}

function packageLabels(result) {
  return result.violations.map((violation) => violation.package).filter(Boolean);
}

function snapshotTree(root) {
  const rows = [];
  const walk = (relDir) => {
    const absoluteDir = path.join(root, relDir);
    const entries = fs
      .readdirSync(absoluteDir, { withFileTypes: true })
      .sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const rel = path.join(relDir, entry.name);
      if (entry.isDirectory()) {
        walk(rel);
      } else if (entry.isFile()) {
        const absolute = path.join(root, rel);
        const data = fs.readFileSync(absolute);
        rows.push({
          path: rel.split(path.sep).join("/"),
          size: data.length,
          mtimeMs: fs.statSync(absolute).mtimeMs,
          sha256: crypto.createHash("sha256").update(data).digest("hex"),
        });
      }
    }
  };
  walk("");
  return rows;
}

test("clean fixture passes", () => {
  const result = withFixture(
    {
      "package.json": JSON.stringify({ name: "fixture", dependencies: {} }, null, 2),
      "impl/node/src/main.mjs": 'import { helper } from "./helper.mjs";\nexport const value = helper;\n',
      "impl/node/src/helper.mjs": "export const helper = 1;\n",
      "conformance/bin/check.mjs": 'import path from "node:path";\nexport const sep = path.sep;\n',
    },
    (root) => checkBoundary({ root })
  );

  assert.equal(result.ok, true, JSON.stringify(result.violations));
  assert.deepEqual(result.violations, []);
  assert.ok(result.scanned.files >= 4);
  assert.equal(result.scanned.manifests, 1);
});

test("this repository passes with explicit exemptions", () => {
  const result = checkBoundary({ root: REPO_ROOT });

  assert.equal(result.ok, true, formatReport(result));
  assert.deepEqual(result.violations, []);
  assert.equal(
    result.unusedExemptions.length,
    0,
    `stale exemptions: ${result.unusedExemptions.map((entry) => entry.path).join(", ")}`
  );
  const applied = result.exemptions.filter((entry) => entry.suppressed > 0);
  assert.ok(applied.length >= 6, `expected >=6 applied exemptions, got ${applied.length}`);
  assert.ok(result.adapterScope.includes("adapters/dsh-v1"));
  assert.ok(result.scanned.adapterFiles >= 3);
});

test("blocks @deepseek-ai/* imports", () => {
  const result = withFixture(
    {
      "impl/node/src/main.mjs": 'import base from "@deepseek-ai/dsh-base";\n',
    },
    (root) => checkBoundary({ root })
  );

  assert.equal(result.ok, false);
  assert.deepEqual(packageLabels(result), ["@deepseek-ai/*"]);
  assert.equal(result.violations[0].rule, "forbidden-import");
  assert.equal(result.violations[0].line, 1);
  assert.equal(result.violations[0].file, "impl/node/src/main.mjs");
});

test("blocks dsh-session-mail and cordis imports", () => {
  const result = withFixture(
    {
      "impl/node/src/a.mjs": 'import mail from "dsh-session-mail";\n',
      "conformance/lib/b.mjs": 'import { Context } from "cordis";\n',
    },
    (root) => checkBoundary({ root })
  );

  assert.equal(result.ok, false);
  assert.deepEqual(packageLabels(result).sort(), ["cordis", "dsh-session-mail"]);
  assert.ok(result.violations.every((violation) => violation.rule === "forbidden-import"));
});

test("blocks dynamic import and require", () => {
  const result = withFixture(
    {
      "impl/node/src/a.mjs": 'const cordis = await import("cordis");\n',
      "impl/node/src/b.cjs": 'const mail = require("dsh-session-mail");\n',
    },
    (root) => checkBoundary({ root })
  );

  assert.equal(result.ok, false);
  assert.deepEqual(packageLabels(result).sort(), ["cordis", "dsh-session-mail"]);
  assert.ok(result.violations.some((violation) => /dynamic import/.test(violation.detail)));
  assert.ok(result.violations.some((violation) => /require/.test(violation.detail)));
});

test("blocks forbidden package.json dependencies", () => {
  const result = withFixture(
    {
      "package.json": JSON.stringify(
        {
          name: "fixture",
          dependencies: { "@deepseek-ai/dsh-base": "1" },
          devDependencies: { cordis: "1" },
          peerDependencies: { "dsh-session-mail": "1" },
          optionalDependencies: { "@deepseek-ai/dsh-web-app": "1" },
        },
        null,
        2
      ),
    },
    (root) => checkBoundary({ root })
  );

  assert.equal(result.ok, false);
  assert.equal(result.violations.length, 4);
  assert.ok(
    result.violations.every((violation) => violation.rule === "forbidden-dependency")
  );
  assert.deepEqual(packageLabels(result).sort(), [
    "@deepseek-ai/*",
    "@deepseek-ai/*",
    "cordis",
    "dsh-session-mail",
  ]);
});

test("blocks forbidden nested package.json dependencies", () => {
  const result = withFixture(
    {
      "impl/node/package.json": JSON.stringify(
        { name: "nested", devDependencies: { "@deepseek-ai/dsh-web-app": "1" } },
        null,
        2
      ),
    },
    (root) => checkBoundary({ root })
  );

  assert.equal(result.ok, false);
  assert.equal(result.violations.length, 1);
  assert.equal(result.violations[0].file, "impl/node/package.json");
  assert.equal(result.scanned.manifests, 1);
});

test("blocks Go, Rust and Cargo dependency references", () => {
  const result = withFixture(
    {
      "impl/go/internal/x.go": 'package x\n\nimport "cordis"\n',
      "impl/rust/src/x.rs": "use dsh_session_mail::Thing;\n",
      "impl/rust/Cargo.toml": '[package]\nname = "fixture"\n\n[dependencies]\ncordis = "1"\n',
    },
    (root) => checkBoundary({ root })
  );

  assert.equal(result.ok, false);
  assert.deepEqual(packageLabels(result).sort(), [
    "cordis",
    "cordis",
    "dsh-session-mail",
  ]);
  assert.equal(result.violations.filter((v) => v.rule === "forbidden-dependency").length, 1);
});

test("blocks .session-mailbox and owner.json references, case-insensitively", () => {
  const result = withFixture(
    {
      "impl/node/src/spool.mjs":
        'const p = path.join(home, ".session-mailbox", "owner.json");\nconst q = "OWNER.JSON";\n',
    },
    (root) => checkBoundary({ root })
  );

  assert.equal(result.ok, false);
  assert.equal(
    result.violations.filter((violation) => violation.rule === "v1-path-reference").length,
    3
  );
  const tokens = new Set(result.violations.map((violation) => violation.token));
  assert.deepEqual([...tokens].sort(), [".session-mailbox", "owner.json"]);
});

test("blocks core imports of any adapter", () => {
  const result = withFixture(
    {
      "impl/node/src/leak.mjs":
        'import { stageRecord } from "../../../adapters/dsh-v1/adapter.mjs";\n',
      "impl/go/internal/x.go": 'package x\n\nimport "example.com/mail-fabric/adapters/dsh-v1"\n',
      "impl/rust/src/x.rs": "use adapters::dsh_v1::stage;\n",
    },
    (root) => checkBoundary({ root })
  );

  assert.equal(result.ok, false);
  assert.equal(result.violations.length, 3);
  assert.ok(
    result.violations.every((violation) => violation.rule === "core-imports-adapter"),
    JSON.stringify(result.violations)
  );
  assert.deepEqual(
    result.violations.map((violation) => violation.file).sort(),
    ["impl/go/internal/x.go", "impl/node/src/leak.mjs", "impl/rust/src/x.rs"]
  );
});

test("blocks dynamic core imports of adapters", () => {
  const result = withFixture(
    {
      "conformance/lib/leak.mjs":
        'const mod = await import("../../adapters/dsh-v1/adapter.mjs");\nexport default mod;\n',
    },
    (root) => checkBoundary({ root })
  );

  assert.equal(result.ok, false);
  assert.equal(result.violations.length, 1);
  assert.equal(result.violations[0].rule, "core-imports-adapter");
  assert.equal(result.violations[0].line, 1);
});

test("allows an adapter to depend on core (one-way)", () => {
  const result = withFixture(
    {
      "adapters/dsh-v1/adapter.mjs":
        'import { canonical } from "../../impl/node/src/canonical.mjs";\nexport const value = canonical;\n',
    },
    (root) => checkBoundary({ root })
  );

  assert.equal(result.ok, true, JSON.stringify(result.violations));
  assert.equal(result.scanned.adapterFiles, 1);
});

test("blocks live artifacts in the read-only adapter", () => {
  const result = withFixture(
    {
      "adapters/dsh-v1/adapter.mjs":
        'const a = ".session-mailbox";\nconst b = "owner.json";\n',
      "adapters/dsh-v1/cli.mjs": 'const c = ".credentials.yaml";\nconst d = "DPAPI";\n',
    },
    (root) => checkBoundary({ root })
  );

  assert.equal(result.ok, false);
  assert.equal(
    result.violations.filter((violation) => violation.rule === "adapter-live-reference").length,
    4
  );
  const tokens = new Set(result.violations.map((violation) => violation.token));
  assert.deepEqual([...tokens].sort(), [
    ".credentials",
    ".session-mailbox",
    "dpapi",
    "owner.json",
  ]);
});

test("clean adapter fixture passes and stays optional", () => {
  const clean = withFixture(
    {
      "adapters/dsh-v1/adapter.mjs": "export const stage = (value) => value;\n",
    },
    (root) => checkBoundary({ root })
  );

  assert.equal(clean.ok, true, JSON.stringify(clean.violations));
  assert.equal(clean.scanned.adapterFiles, 1);

  const noAdapter = withFixture(
    {
      "impl/node/src/main.mjs": "export const ok = 1;\n",
    },
    (root) => checkBoundary({ root })
  );
  assert.equal(noAdapter.ok, true);
  assert.equal(noAdapter.scanned.adapterFiles, 0);
});

test("adapter exemption is exact-path, not directory-wide", () => {
  const result = withFixture(
    {
      "adapters/dsh-v1/test/adapter-boundary.test.mjs":
        'const token = ".session-mailbox";\n',
      "adapters/dsh-v1/test/other.test.mjs": 'const token = ".session-mailbox";\n',
    },
    (root) => checkBoundary({ root })
  );

  assert.equal(result.ok, false);
  assert.equal(result.violations.length, 1);
  assert.equal(result.violations[0].file, "adapters/dsh-v1/test/other.test.mjs");
  assert.ok(
    result.exemptions.find(
      (entry) => entry.path === "adapters/dsh-v1/test/adapter-boundary.test.mjs"
    ).suppressed >= 1
  );
});

test("honors exact exemptions but not sibling files", () => {
  const result = withFixture(
    {
      "conformance/bin/mf-boundary-check.mjs": 'const TOKEN = ".session-mailbox";\n',
      "conformance/test/mf-boundary-check.test.mjs": 'const TOKEN = "owner.json";\n',
      "conformance/bin/other.mjs": 'const TOKEN = ".session-mailbox";\n',
    },
    (root) => checkBoundary({ root })
  );

  assert.equal(result.ok, false);
  assert.equal(result.violations.length, 1);
  assert.equal(result.violations[0].file, "conformance/bin/other.mjs");
  assert.ok(
    result.exemptions.find((entry) => entry.path === "conformance/bin/mf-boundary-check.mjs")
      .suppressed >= 1
  );
  assert.ok(
    result.exemptions.find(
      (entry) => entry.path === "conformance/test/mf-boundary-check.test.mjs"
    ).suppressed >= 1
  );
});

test("skips node_modules, build output and target directories", () => {
  const result = withFixture(
    {
      "impl/node/node_modules/dep/index.js": 'import "cordis";\n',
      "impl/rust/target/debug/generated.rs": "use cordis;\n",
      "impl/go/bin/tool.go": 'package main\n\nimport "cordis"\n',
      "conformance/bin/ok.mjs": 'import "node:path";\n',
    },
    (root) => checkBoundary({ root })
  );

  assert.equal(result.ok, true, JSON.stringify(result.violations));
  assert.ok(result.scanned.dirsSkipped >= 3);
});

test("CLI exits 1 on violations and 0 on a clean tree", () => {
  withFixture(
    {
      "impl/node/src/main.mjs": 'import base from "@deepseek-ai/dsh-base";\n',
    },
    (root) => {
      const bad = runCli(root);
      assert.equal(bad.status, 1, bad.stderr);
      assert.equal(bad.json.ok, false);
      assert.ok(bad.json.violations.length > 0);
    }
  );

  withFixture(
    {
      "impl/node/src/main.mjs": "export const ok = 1;\n",
    },
    (root) => {
      const good = runCli(root);
      assert.equal(good.status, 0, good.stderr);
      assert.equal(good.json.ok, true);
      assert.deepEqual(good.json.violations, []);
    }
  );
});

test("CLI exits 2 for a missing root", () => {
  const missing = path.join(
    os.tmpdir(),
    `mf-boundary-missing-${process.pid}-${Date.now()}`
  );
  const result = spawnSync(process.execPath, [CLI, "--root", missing], {
    encoding: "utf8",
  });

  assert.equal(result.status, 2);
  assert.match(result.stderr, /boundary guard:/);
});

test("human report names the rule and location", () => {
  const result = withFixture(
    {
      "impl/node/src/main.mjs": 'import base from "@deepseek-ai/dsh-base";\n',
    },
    (root) => checkBoundary({ root })
  );
  const report = formatReport(result);

  assert.match(report, /FAIL: 1 boundary violation/);
  assert.match(report, /\[forbidden-import\] impl\/node\/src\/main\.mjs:1/);
  assert.match(report, /@deepseek-ai\/\*/);
});

test("guard is read-only", () => {
  const root = writeFixture({
    "impl/node/src/main.mjs": "export const ok = 1;\n",
    "package.json": JSON.stringify({ name: "fixture" }),
  });
  try {
    const before = snapshotTree(root);
    const result = checkBoundary({ root });
    const after = snapshotTree(root);
    assert.equal(result.ok, true);
    assert.deepEqual(after, before);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
