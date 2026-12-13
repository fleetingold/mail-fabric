#!/usr/bin/env node
// Guard the npm source tarball: it must not carry Rust/Go build outputs and
// must stay small. `npm pack` otherwise includes `packages/core/impl/rust/target`
// when a local build exists (observed: a 400 MB tarball; expected: ~0.6 MB).
//
// Usage:
//   node scripts/release/check-package.mjs
//   node scripts/release/check-package.mjs --json
//
// Exit codes: 0 = within limits, 1 = tarball too large or contains build output,
// 2 = npm pack could not be parsed.

import { execSync } from "node:child_process";
import { REPO_ROOT, parseArgs } from "./lib.mjs";

const FIVE_MIB = 5 * 1024 * 1024;
const TWENTY_MIB = 20 * 1024 * 1024;
const FORBIDDEN = [/(^|\/)target\//, /(^|\/)node_modules\//, /(^|\/)impl\/go\/bin\//];

function packJson() {
  const raw = execSync("npm pack --workspace @mail-fabric/core --dry-run --json", {
    cwd: REPO_ROOT,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    maxBuffer: 64 * 1024 * 1024,
  });
  const parsed = JSON.parse(raw);
  if (!Array.isArray(parsed) || parsed.length !== 1) {
    throw new Error(`unexpected npm pack output: ${raw.slice(0, 200)}`);
  }
  return parsed[0];
}

function main(argv) {
  const opts = parseArgs(argv, {
    defaults: { json: false, maxSize: FIVE_MIB, maxUnpacked: TWENTY_MIB, help: false },
    flags: { "--json": "json" },
    values: { "--max-size": "maxSize", "--max-unpacked": "maxUnpacked" },
  });
  if (opts.help) {
    console.log(
      "Usage: node scripts/release/check-package.mjs [--json] [--max-size <bytes>] [--max-unpacked <bytes>]"
    );
    return 0;
  }

  const pack = packJson();
  const findings = [];
  if (pack.size > Number(opts.maxSize)) {
    findings.push(`tarball ${pack.size} bytes exceeds ${opts.maxSize}`);
  }
  if (pack.unpackedSize > Number(opts.maxUnpacked)) {
    findings.push(`unpacked ${pack.unpackedSize} bytes exceeds ${opts.maxUnpacked}`);
  }
  for (const file of pack.files ?? []) {
    if (FORBIDDEN.some((pattern) => pattern.test(file.path))) {
      findings.push(`forbidden path in tarball: ${file.path}`);
    }
  }

  const report = {
    package: pack.id,
    filename: pack.filename,
    size: pack.size,
    unpackedSize: pack.unpackedSize,
    fileCount: pack.files?.length ?? 0,
    limits: { size: Number(opts.maxSize), unpackedSize: Number(opts.maxUnpacked) },
    findings,
    result: findings.length === 0 ? "pass" : "fail",
  };

  if (opts.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log("mail-fabric npm package guard");
    console.log(`package: ${report.package}`);
    console.log(`tarball: ${report.filename}`);
    console.log(`size: ${report.size} bytes (limit ${report.limits.size})`);
    console.log(`unpacked: ${report.unpackedSize} bytes (limit ${report.limits.unpackedSize})`);
    console.log(`files: ${report.fileCount}`);
    for (const finding of findings) console.log(`FAIL  ${finding}`);
    console.log(`result: ${report.result.toUpperCase()}`);
  }
  return findings.length === 0 ? 0 : 1;
}

try {
  process.exitCode = main(process.argv.slice(2));
} catch (error) {
  console.error(`error: npm pack guard could not run: ${error.message}`);
  process.exitCode = 2;
}
