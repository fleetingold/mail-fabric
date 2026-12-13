import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const SCRIPT = path.join(
  path.dirname(fileURLToPath(import.meta.url)),
  "check-oss-hygiene.mjs"
);

// Build sensitive fixtures from parts so this test file itself stays clean
// under the scanner it tests.
const FAKE_GITHUB_TOKEN = "gh" + "p_" + "a".repeat(36);
const FAKE_PRIVATE_KEY = "-----BEGIN " + "PRIVATE KEY-----";
const BS = String.fromCharCode(92);
const FAKE_WINDOWS_PATH = "C:" + BS + "Users" + BS + "alice" + BS + "state";
const FAKE_WINDOWS_PATH_ESCAPED =
  "C:" + BS + BS + "Users" + BS + BS + "alice" + BS + BS + "state";
const FAKE_WINDOWS_PATH_FORWARD =
  "C:" + "/" + "Users" + "/" + "alice/state";
const FAKE_HOME_PATH = "/home/" + "alice/state";
const FAKE_MNT_PATH = "/mnt/c/" + "Users" + "/" + "alice/state";
const FAKE_HOME_SPAN = "`" + FAKE_HOME_PATH + "`";
const FAKE_PROFILE_VAR = "%USER" + "PROFILE%";
const TAGLINE = "Cross-platform message fabric for agents.";

function makeRoot(t, files) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "mf-oss-hygiene-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(root, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    if (Buffer.isBuffer(content)) {
      fs.writeFileSync(abs, content);
    } else {
      fs.writeFileSync(abs, content, "utf8");
    }
  }
  return root;
}

function runRaw(root, args) {
  return spawnSync(
    process.execPath,
    [SCRIPT, "--root", root, "--all", ...args],
    { encoding: "utf8" }
  );
}

function run(root, args = []) {
  return runRaw(root, ["--no-name-report", ...args]);
}

test("clean tree passes", (t) => {
  const root = makeRoot(t, {
    "README.md": "# demo\n",
    "src/app.mjs": "export const ok = true;\n",
  });
  const result = run(root);
  assert.equal(result.status, 0, result.stderr + result.stdout);
  assert.match(result.stdout, /result: PASS/);
  assert.match(result.stdout, /PASS - 0 finding\(s\)/);
});

test("a GitHub-shaped token fails the gate and is not echoed", (t) => {
  const root = makeRoot(t, {
    "src/config.mjs": `export const token = "${FAKE_GITHUB_TOKEN}";\n`,
  });
  const result = run(root);
  assert.equal(result.status, 1, result.stderr + result.stdout);
  assert.match(result.stdout, /secret:github-token src\/config\.mjs:1/);
  assert.match(result.stdout, /result: FAIL/);
  assert.equal(result.stdout.includes(FAKE_GITHUB_TOKEN), false);
});

test("a private key block fails the gate", (t) => {
  const root = makeRoot(t, {
    "fixtures/key.txt": `${FAKE_PRIVATE_KEY}\nMIIBVAIBADANBgkq\n`,
  });
  const result = run(root);
  assert.equal(result.status, 1, result.stderr + result.stdout);
  assert.match(result.stdout, /secret:private-key-block fixtures\/key\.txt:1/);
});

test("sensitive filenames fail the gate", (t) => {
  const root = makeRoot(t, {
    "owner.json": "{}\n",
    ".env": "EXAMPLE=1\n",
    "certs/server.pem": "not a key\n",
  });
  const result = run(root);
  assert.equal(result.status, 1, result.stderr + result.stdout);
  assert.match(result.stdout, /filename:v1-owner-roster owner\.json/);
  assert.match(result.stdout, /filename:dotenv-file \.env/);
  assert.match(result.stdout, /filename:private-key-file certs\/server\.pem/);
});

test("public key files are allowed; a private-key block is still caught", (t) => {
  const root = makeRoot(t, {
    "scripts/release/keys/provenance-release.pub.pem":
      "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAtest\n-----END PUBLIC KEY-----\n",
    "certs/server.pub.pem": `${FAKE_PRIVATE_KEY}\nMIIBVAIBADANBgkq\n`,
  });
  const result = run(root);
  assert.equal(result.status, 1, result.stderr + result.stdout);
  assert.doesNotMatch(result.stdout, /filename:private-key-file/);
  assert.match(
    result.stdout,
    /secret:private-key-block certs\/server\.pub\.pem:1/
  );
});

test("private paths warn by default and fail only with --fail-on-paths", (t) => {
  const root = makeRoot(t, {
    "src/paths.mjs": [
      `export const win = "${FAKE_WINDOWS_PATH}";`,
      `export const home = "${FAKE_HOME_PATH}";`,
      `export const profile = "${FAKE_PROFILE_VAR}";`,
      `export const escaped = "${FAKE_WINDOWS_PATH_ESCAPED}";`,
      `export const forward = "${FAKE_WINDOWS_PATH_FORWARD}";`,
      `export const mnt = "${FAKE_MNT_PATH}";`,
      `export const span = ${FAKE_HOME_SPAN};`,
      "export const loopback = \"127.0.0.1\";",
      "",
    ].join("\n"),
  });

  const reportOnly = run(root);
  assert.equal(reportOnly.status, 0, reportOnly.stderr + reportOnly.stdout);
  assert.match(reportOnly.stdout, /WARN path:windows-home src\/paths\.mjs:1/);
  assert.match(reportOnly.stdout, /WARN path:unix-home src\/paths\.mjs:2/);
  assert.match(reportOnly.stdout, /WARN path:userprofile-variable src\/paths\.mjs:3/);
  assert.match(reportOnly.stdout, /WARN path:windows-home-escaped src\/paths\.mjs:4/);
  assert.match(reportOnly.stdout, /WARN path:windows-home-forward src\/paths\.mjs:5/);
  assert.match(reportOnly.stdout, /WARN path:windows-user-under-mnt src\/paths\.mjs:6/);
  assert.match(reportOnly.stdout, /WARN path:unix-home src\/paths\.mjs:7/);
  assert.doesNotMatch(reportOnly.stdout, /127\.0\.0\.1/);
  assert.match(reportOnly.stdout, /result: PASS/);

  const gated = run(root, ["--fail-on-paths"]);
  assert.equal(gated.status, 1, gated.stderr + gated.stdout);
  assert.match(gated.stdout, /result: FAIL/);
});

test("frozen spec fixtures are exact-path exemptions", (t) => {
  const root = makeRoot(t, {
    "spec/vectors/boundary.v0.json": `{"store_path":"${FAKE_HOME_PATH}"}\n`,
  });
  const result = run(root, ["--fail-on-paths"]);
  assert.equal(result.status, 0, result.stderr + result.stdout);
  assert.match(result.stdout, /private paths: 0 finding\(s\)/);
  assert.match(result.stdout, /EXEMPT spec\/vectors\/boundary\.v0\.json \(1 refs\)/);
  assert.match(result.stdout, /result: PASS/);
});

test("binary files are skipped without a content finding", (t) => {
  const root = makeRoot(t, {
    "assets/blob.bin": Buffer.concat([
      Buffer.from([0x00, 0x01, 0x02]),
      Buffer.from(`not-a-token ${FAKE_GITHUB_TOKEN}`),
    ]),
  });
  const result = run(root);
  assert.equal(result.status, 0, result.stderr + result.stdout);
  assert.match(result.stdout, /1 skipped/);
});

test("--json is machine-readable and keeps the gate result", (t) => {
  const root = makeRoot(t, {
    "src/config.mjs": `export const token = "${FAKE_GITHUB_TOKEN}";\n`,
  });
  const result = run(root, ["--json"]);
  assert.equal(result.status, 1, result.stderr + result.stdout);
  const report = JSON.parse(result.stdout);
  assert.equal(report.result, "fail");
  assert.equal(report.gate.findings.length, 1);
  assert.equal(report.gate.findings[0].rule, "github-token");
  assert.ok(Array.isArray(report.paths.exemptions));
  assert.equal(report.names, null);
});

test("the name section is report-only and does not fail the check", (t) => {
  const root = makeRoot(t, {
    "README.md": `# demo\n\n${TAGLINE}\n`,
    "docs/naming.md": "Candidate: Missor (not selected).\n",
  });
  const result = runRaw(root, []);
  assert.equal(result.status, 0, result.stderr + result.stdout);
  assert.match(result.stdout, /name status \(report only; never fails this check\)/);
  assert.match(result.stdout, /tagline present in README\.md: yes/);
  assert.match(result.stdout, /candidate Missor: 1 reference\(s\) in 1 file\(s\)/);
  assert.match(result.stdout, /availability checks: not-performed/);
  assert.match(result.stdout, /result: PASS/);
});
