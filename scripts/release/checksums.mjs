#!/usr/bin/env node
// Generate or verify a sha256sum-compatible checksum file for release artifacts.
//
// The output format is `<lowercase hex>  <relative/path>` (two spaces), so it
// verifies with `cd <dir> && sha256sum -c SHA256SUMS` on Linux and with
// `Get-FileHash`-based tooling on Windows. The checksum file itself is never
// included in the manifest.
//
// Usage:
//   node scripts/release/checksums.mjs --dir dist
//   node scripts/release/checksums.mjs --dir dist --verify
//   node scripts/release/checksums.mjs --dir dist --out dist/SHA256SUMS --json
//
// Exit codes: 0 = generated/verified, 1 = verification mismatch, 2 = usage/I/O.

import fs from "node:fs";
import path from "node:path";
import { parseArgs, repoRelative, sha256File, toPosix, walkFiles, writeText } from "./lib.mjs";

const LINE_RE = /^([0-9a-f]{64}) {2}(.+)$/;

function generate(dir, out) {
  const files = walkFiles(dir).filter((rel) => path.resolve(dir, rel) !== path.resolve(out));
  const lines = files.map((rel) => `${sha256File(path.join(dir, rel))}  ${toPosix(rel)}`);
  writeText(out, lines.length > 0 ? `${lines.join("\n")}\n` : "");
  return { count: files.length, files: files.map(toPosix) };
}

function verify(dir, out) {
  if (!fs.existsSync(out)) {
    return { ok: false, error: `checksum file not found: ${out}` };
  }
  const expected = new Map();
  const malformed = [];
  const duplicates = [];
  const lines = fs.readFileSync(out, "utf8").split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (line === "") continue;
    const match = LINE_RE.exec(line);
    if (match === null) {
      malformed.push({ line: i + 1, value: line });
      continue;
    }
    const [, hash, rel] = match;
    if (expected.has(rel)) {
      duplicates.push(rel);
      continue;
    }
    expected.set(rel, hash);
  }

  const actualFiles = walkFiles(dir).filter((rel) => path.resolve(dir, rel) !== path.resolve(out));
  const actual = new Set(actualFiles.map(toPosix));
  const missing = [...expected.keys()].filter((rel) => !actual.has(rel));
  const extra = [...actual].filter((rel) => !expected.has(rel));
  const changed = [];
  for (const rel of actualFiles.map(toPosix)) {
    if (!expected.has(rel)) continue;
    const hash = sha256File(path.join(dir, rel));
    if (hash !== expected.get(rel)) {
      changed.push({ file: rel, expected: expected.get(rel), actual: hash });
    }
  }

  const ok =
    malformed.length === 0 &&
    duplicates.length === 0 &&
    missing.length === 0 &&
    extra.length === 0 &&
    changed.length === 0;
  return { ok, checked: expected.size, missing, extra, changed, malformed, duplicates };
}

function main(argv) {
  const opts = parseArgs(argv, {
    defaults: { dir: "dist", out: null, verify: false, json: false, help: false },
    flags: { "--verify": "verify", "--json": "json" },
    values: { "--dir": "dir", "--out": "out" },
  });
  if (opts.help) {
    console.log(
      "Usage: node scripts/release/checksums.mjs [--dir <dir>] [--out <file>] [--verify] [--json]"
    );
    return 0;
  }

  const dir = path.resolve(opts.dir);
  if (!fs.existsSync(dir) || !fs.statSync(dir).isDirectory()) {
    throw new Error(`artifact directory not found: ${dir}`);
  }
  const out = path.resolve(opts.out ?? path.join(dir, "SHA256SUMS"));

  if (opts.verify) {
    const result = verify(dir, out);
    if (opts.json) {
      console.log(JSON.stringify({ dir: repoRelative(dir), out: repoRelative(out), ...result }, null, 2));
    } else {
      console.log("mail-fabric artifact checksums");
      console.log(`directory: ${repoRelative(dir)}`);
      console.log(`checksum file: ${repoRelative(out)}`);
      if (!result.ok) {
        if (result.error) console.log(`FAIL  ${result.error}`);
        for (const entry of result.malformed ?? []) console.log(`FAIL  malformed line ${entry.line}`);
        for (const rel of result.duplicates ?? []) console.log(`FAIL  duplicate entry ${rel}`);
        for (const rel of result.missing ?? []) console.log(`FAIL  missing file ${rel}`);
        for (const rel of result.extra ?? []) console.log(`FAIL  unlisted file ${rel}`);
        for (const entry of result.changed ?? []) {
          console.log(`FAIL  changed ${entry.file}`);
          console.log(`      expected ${entry.expected}`);
          console.log(`      actual   ${entry.actual}`);
        }
        console.log("result: FAIL");
      } else {
        console.log(`checked: ${result.checked} file(s)`);
        console.log("result: PASS");
      }
    }
    return result.ok ? 0 : 1;
  }

  const result = generate(dir, out);
  if (opts.json) {
    console.log(JSON.stringify({ dir: repoRelative(dir), out: repoRelative(out), ...result }, null, 2));
  } else {
    console.log("mail-fabric artifact checksums");
    console.log(`directory: ${repoRelative(dir)}`);
    console.log(`files: ${result.count}`);
    console.log(`output: ${repoRelative(out)}`);
    console.log("result: PASS");
  }
  return 0;
}

try {
  process.exitCode = main(process.argv.slice(2));
} catch (error) {
  console.error(`error: ${error.message}`);
  process.exitCode = 2;
}
