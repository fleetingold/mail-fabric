// Regression test for the release workflow's tag resolution step.
//
// A tag-push checkout can leave `refs/tags/<tag>` as a lightweight tag
// pointing directly at the commit. `verify-version.mjs --tag` deliberately
// rejects that, so the workflow must rebuild the ref from origin before it
// verifies. These tests run the actual `run:` block from release.yml in a
// temporary repository whose remote has an annotated tag, after replacing the
// local tag with the lightweight ref checkout leaves behind.

import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
const WORKFLOW = path.join(ROOT, ".github/workflows/release.yml");
const STEP_NAME = "Resolve and check out the release tag";
const TAG = "v0.1.0-beta.1";
const VERSION = "0.1.0-beta.1";

// Git for Windows ships bash next to git, but a bare `bash` on PATH can be the
// WSL launcher, which does not see the Windows temporary directory the same
// way. Prefer the Git installation when it exists.
function resolveBash() {
  if (process.platform !== "win32") return "bash";
  const roots = [
    process.env.ProgramFiles,
    process.env.ProgramW6432,
    process.env["ProgramFiles(x86)"],
    "C:\\Program Files",
    process.env.LOCALAPPDATA ? path.join(process.env.LOCALAPPDATA, "Programs") : null,
  ];
  for (const root of roots) {
    if (!root) continue;
    const candidate = path.join(root, "Git", "bin", "bash.exe");
    if (fs.existsSync(candidate)) return candidate;
  }
  return "bash";
}

const BASH = resolveBash();

function tempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "mf-release-tag-"));
}

function run(command, args, cwd, env = process.env) {
  return spawnSync(command, args, {
    cwd,
    env,
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
  });
}

function git(args, cwd) {
  const result = run("git", args, cwd);
  assert.equal(
    result.status,
    0,
    `git ${args.join(" ")} failed:\n${result.stdout ?? ""}${result.stderr ?? ""}`
  );
  return (result.stdout ?? "").trim();
}

// Extract the shell body of a workflow step. This keeps the test tied to the
// command that actually runs in CI instead of a copy that can drift.
function workflowRunBlock(stepName) {
  const lines = fs.readFileSync(WORKFLOW, "utf8").split(/\r?\n/);
  const escape = (value) => value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const stepStart = lines.findIndex((line) =>
    new RegExp(`^\\s*- name: ${escape(stepName)}$`).test(line)
  );
  assert.notEqual(stepStart, -1, `workflow step not found: ${stepName}`);

  let runLine = -1;
  for (let i = stepStart + 1; i < lines.length; i += 1) {
    const trimmed = lines[i].trim();
    if (trimmed.startsWith("- name:")) break;
    if (trimmed === "run: |") {
      runLine = i;
      break;
    }
  }
  assert.notEqual(runLine, -1, `run block not found for workflow step: ${stepName}`);

  const runIndent = lines[runLine].search(/\S/);
  const block = [];
  for (let i = runLine + 1; i < lines.length; i += 1) {
    const line = lines[i];
    if (line.trim() === "") {
      block.push("");
      continue;
    }
    if (line.search(/\S/) <= runIndent) break;
    block.push(line);
  }
  while (block.length > 0 && block[block.length - 1].trim() === "") block.pop();
  assert.ok(block.length > 0, `empty run block for workflow step: ${stepName}`);

  const contentIndent = Math.min(
    ...block.filter((line) => line.trim() !== "").map((line) => line.search(/\S/))
  );
  return `${block.map((line) => line.slice(contentIndent)).join("\n")}\n`;
}

function createRepository() {
  const dir = tempDir();
  const origin = path.join(dir, "origin.git");
  const seed = path.join(dir, "seed");
  const work = path.join(dir, "work");

  git(["init", "--quiet", "--bare", origin], dir);
  git(["symbolic-ref", "HEAD", "refs/heads/main"], origin);

  git(["init", "--quiet", "--initial-branch=main", seed], dir);
  git(["config", "user.name", "Release Tag Test"], seed);
  git(["config", "user.email", "release-tag-test@example.com"], seed);
  fs.writeFileSync(path.join(seed, "VERSION"), `${VERSION}\n`);
  git(["add", "."], seed);
  git(["commit", "--quiet", "-m", "release target"], seed);
  git(["tag", "--annotate", TAG, "--message", "release tag"], seed);

  const tagObject = git(["rev-parse", `refs/tags/${TAG}`], seed);
  const commit = git(["rev-parse", "HEAD"], seed);
  git(
    [
      "push",
      "--quiet",
      origin,
      "refs/heads/main:refs/heads/main",
      `refs/tags/${TAG}:refs/tags/${TAG}`,
    ],
    seed
  );
  git(["clone", "--quiet", origin, work], dir);

  return { dir, origin, work, tagObject, commit };
}

// Reproduce what the checkout step can leave behind: the tag name exists, but
// it is a commit ref instead of the annotated tag object.
function makeLocalTagLightweight(work, tag, commit) {
  git(["update-ref", `refs/tags/${tag}`, commit], work);
  assert.equal(git(["cat-file", "-t", `refs/tags/${tag}`], work), "commit");
}

function runResolveStep(work, env) {
  const outputName = "github-output.txt";
  const outputFile = path.join(work, outputName);
  fs.rmSync(outputFile, { force: true });
  const script = path.join(work, "resolve-release-tag.sh");
  fs.writeFileSync(script, workflowRunBlock(STEP_NAME));

  const result = run(BASH, ["./resolve-release-tag.sh"], work, {
    ...process.env,
    GITHUB_OUTPUT: outputName,
    ...env,
  });
  const outputs = fs.existsSync(outputFile) ? fs.readFileSync(outputFile, "utf8") : "";
  return { result, outputs };
}

function assertResolved(repo, outputs) {
  assert.equal(git(["cat-file", "-t", `refs/tags/${TAG}`], repo.work), "tag");
  assert.equal(git(["rev-parse", `refs/tags/${TAG}`], repo.work), repo.tagObject);
  assert.equal(git(["rev-parse", `refs/tags/${TAG}^{commit}`], repo.work), repo.commit);
  assert.equal(git(["rev-parse", "HEAD"], repo.work), repo.commit);
  const symbolic = run("git", ["symbolic-ref", "--quiet", "HEAD"], repo.work);
  assert.notEqual(symbolic.status, 0, "HEAD must be detached at the release tag");
  assert.match(outputs, new RegExp(`^tag=${TAG}$`, "m"));
  assert.match(outputs, new RegExp(`^version=${VERSION}$`, "m"));
  assert.match(outputs, new RegExp(`^commit=${repo.commit}$`, "m"));
}

test("release resolve repairs a lightweight local tag on a tag push", () => {
  const repo = createRepository();
  try {
    makeLocalTagLightweight(repo.work, TAG, repo.commit);
    const { result, outputs } = runResolveStep(repo.work, {
      INPUT_TAG: "",
      GITHUB_REF_NAME: TAG,
    });
    assert.equal(result.status, 0, `${result.stdout ?? ""}${result.stderr ?? ""}`);
    assertResolved(repo, outputs);
  } finally {
    fs.rmSync(repo.dir, { recursive: true, force: true });
  }
});

test("release resolve repairs a lightweight local tag on a workflow_dispatch input", () => {
  const repo = createRepository();
  try {
    makeLocalTagLightweight(repo.work, TAG, repo.commit);
    const { result, outputs } = runResolveStep(repo.work, {
      INPUT_TAG: TAG,
      GITHUB_REF_NAME: "",
    });
    assert.equal(result.status, 0, `${result.stdout ?? ""}${result.stderr ?? ""}`);
    assertResolved(repo, outputs);
  } finally {
    fs.rmSync(repo.dir, { recursive: true, force: true });
  }
});

test("release resolve fails closed when the requested tag is absent from origin", () => {
  const missing = "v9.9.9";
  const repo = createRepository();
  try {
    makeLocalTagLightweight(repo.work, missing, repo.commit);
    const { result } = runResolveStep(repo.work, {
      INPUT_TAG: missing,
      GITHUB_REF_NAME: "",
    });
    assert.notEqual(result.status, 0, "a tag missing from origin must fail the step");
    const leftover = run("git", ["rev-parse", "--verify", "--quiet", `refs/tags/${missing}`], repo.work);
    assert.notEqual(leftover.status, 0, "the local tag must not survive a failed fetch");
    assert.match(`${result.stdout ?? ""}${result.stderr ?? ""}`, /v9\.9\.9/);
    assert.equal(git(["cat-file", "-t", `refs/tags/${TAG}`], repo.work), "tag");
  } finally {
    fs.rmSync(repo.dir, { recursive: true, force: true });
  }
});
