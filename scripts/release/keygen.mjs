#!/usr/bin/env node
// Generate the Ed25519 release provenance key pair.
//
// The private half is written only to an explicit path outside the repository
// and receives an owner-only ACL. The public half is written to the path pinned
// by the policy's `releaseKey.publicKeyPath`. The command prints the public
// path, key id and a non-secret permission summary; it never prints key
// material and it does not echo the private path.
//
// Usage:
//   node scripts/release/keygen.mjs --private-out <outside-repo.pem> \
//     [--policy <policy.json>] [--owner <account>] [--force] [--json]
//
// `--owner` is only meaningful on Windows. It is required when the process
// runs as a service account but the key must be usable by an interactive
// desktop account. The owner is set on the private file and on a newly created
// private-key directory.
//
// Exit codes: 0 = pass, 2 = usage/I/O/policy/permission error.

import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { REPO_ROOT, parseArgs, repoRelative } from "./lib.mjs";
import { loadPolicy, publicKeyId } from "./provenance.mjs";

const DEFAULT_POLICY = path.join(
  REPO_ROOT,
  "scripts/release/policies/artifact-provenance.json"
);
const SCRIPT_PATH = fileURLToPath(import.meta.url);

function isInside(root, target) {
  const relative = path.relative(root, path.resolve(target));
  return relative !== "" && !relative.startsWith("..") && !path.isAbsolute(relative);
}

function currentAccount() {
  return execFileSync("whoami", [], {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  }).trim();
}

function isServiceAccount(account) {
  const value = account.toLowerCase();
  return (
    value === "nt authority\\system" ||
    value === "nt authority\\local service" ||
    value === "nt authority\\network service" ||
    value.startsWith("nt service\\") ||
    value.endsWith("$")
  );
}

function icacls(args) {
  try {
    return execFileSync("icacls", args, {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
  } catch (error) {
    const detail = error.stderr ? String(error.stderr).trim() : error.message;
    throw new Error(`icacls failed: ${detail}`);
  }
}

function setOwnerOnlyAcl(target, owner, directory) {
  icacls([target, "/setowner", owner]);
  icacls([
    target,
    "/inheritance:r",
    "/grant:r",
    `${owner}:${directory ? "(OI)(CI)" : ""}F`,
  ]);
}

function powershellCandidates() {
  const candidates = [];
  const programFiles = process.env.ProgramFiles;
  if (programFiles) {
    candidates.push(path.join(programFiles, "PowerShell", "7", "pwsh.exe"));
  }
  try {
    const found = execFileSync("where.exe", ["pwsh"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    for (const line of found.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (trimmed) candidates.push(trimmed);
    }
  } catch {
    // pwsh is optional; Windows PowerShell is the fallback.
  }
  const systemRoot = process.env.SystemRoot ?? "C:\\Windows";
  candidates.push(
    path.join(
      systemRoot,
      "System32",
      "WindowsPowerShell",
      "v1.0",
      "powershell.exe"
    )
  );
  return [...new Set(candidates)].filter((candidate) =>
    fs.existsSync(candidate)
  );
}

function readWindowsAcl(file) {
  const script = [
    "$ErrorActionPreference='Stop';",
    "$a=Get-Acl -LiteralPath $env:MF_KEYGEN_FILE;",
    "$aces=@($a.Access | ForEach-Object {",
    "  [pscustomobject]@{",
    "    identity=$_.IdentityReference.Value;",
    "    rights=$_.FileSystemRights.ToString();",
    "    inherited=[bool]$_.IsInherited;",
    "    type=$_.AccessControlType.ToString()",
    "  }",
    "});",
    "[pscustomobject]@{ owner=$a.Owner; aces=$aces } |",
    "  ConvertTo-Json -Compress -Depth 4",
  ].join(" ");
  let output = null;
  let lastError = null;
  for (const shell of powershellCandidates()) {
    try {
      output = execFileSync(
        shell,
        ["-NoProfile", "-NonInteractive", "-Command", script],
        {
          encoding: "utf8",
          stdio: ["ignore", "pipe", "pipe"],
          env: { ...process.env, MF_KEYGEN_FILE: file },
        }
      );
      break;
    } catch (error) {
      lastError = error;
    }
  }
  if (output === null) {
    const detail = lastError?.stderr
      ? String(lastError.stderr).trim()
      : lastError?.message ?? "no PowerShell host available";
    throw new Error(`could not read the private key ACL: ${detail}`);
  }
  let parsed;
  try {
    parsed = JSON.parse(output.trim());
  } catch {
    throw new Error("could not parse the private key ACL");
  }
  const aces = Array.isArray(parsed.aces)
    ? parsed.aces
    : parsed.aces
      ? [parsed.aces]
      : [];
  return { owner: String(parsed.owner ?? ""), aces };
}

function assertOwnerOnly(summary, owner) {
  const same = (left, right) => left.toLowerCase() === right.toLowerCase();
  if (!same(summary.owner, owner)) {
    throw new Error(
      `private key owner is ${summary.owner || "unknown"}, expected ${owner}`
    );
  }
  if (summary.aces.length !== 1) {
    throw new Error(
      `private key ACL has ${summary.aces.length} entries, expected exactly 1`
    );
  }
  const [ace] = summary.aces;
  if (!same(String(ace.identity ?? ""), owner)) {
    throw new Error(`private key ACL grants ${ace.identity}, expected ${owner}`);
  }
  if (ace.inherited) {
    throw new Error("private key ACL entry is inherited");
  }
  if (ace.type !== "Allow") {
    throw new Error(`private key ACL entry is ${ace.type}, expected Allow`);
  }
  if (!/fullcontrol/i.test(String(ace.rights ?? ""))) {
    throw new Error(
      `private key ACL rights are ${ace.rights}, expected FullControl`
    );
  }
}

function hardenPrivateKey(file, options) {
  if (process.platform !== "win32") {
    fs.chmodSync(file, 0o600);
    const mode = fs.statSync(file).mode & 0o777;
    if (mode !== 0o600) {
      throw new Error(
        `private key mode is ${mode.toString(8)}, expected 600`
      );
    }
    return {
      acl: "0600",
      owner: process.env.USER ?? process.env.LOGNAME ?? "current user",
      verified: true,
    };
  }

  const current = currentAccount();
  const owner = options.owner ?? current;
  if (!options.owner && isServiceAccount(current)) {
    console.error(
      `warning: running as ${current}; pass --owner <interactive-account> ` +
        "if the key must be readable by a desktop user"
    );
  }
  setOwnerOnlyAcl(file, owner, false);
  const summary = readWindowsAcl(file);
  assertOwnerOnly(summary, owner);
  return { acl: "owner-only", owner: summary.owner, verified: true };
}

function hardenPrivateDirectory(directory, owner) {
  if (process.platform !== "win32") {
    fs.chmodSync(directory, 0o700);
    const mode = fs.statSync(directory).mode & 0o777;
    if (mode !== 0o700) {
      throw new Error(
        `private key directory mode is ${mode.toString(8)}, expected 700`
      );
    }
    return "0700";
  }
  setOwnerOnlyAcl(directory, owner, true);
  return "owner-only";
}

function validatePrivatePath(privatePath) {
  const realRepo = fs.realpathSync(REPO_ROOT);
  if (privatePath === realRepo || isInside(realRepo, privatePath)) {
    throw new Error("private key path must be outside the repository");
  }
  const parent = path.dirname(privatePath);
  const parentExisted = fs.existsSync(parent);
  fs.mkdirSync(parent, { recursive: true, mode: 0o700 });
  const realParent = fs.realpathSync(parent);
  if (realParent === realRepo || isInside(realRepo, realParent)) {
    throw new Error("private key directory must be outside the repository");
  }
  if (fs.existsSync(privatePath)) {
    const realFile = fs.realpathSync(privatePath);
    if (realFile === realRepo || isInside(realRepo, realFile)) {
      throw new Error("private key path must be outside the repository");
    }
  }
  return { parent, parentExisted };
}

function writePublicKey(file, pem) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, pem, { mode: 0o644 });
  try {
    fs.chmodSync(file, 0o644);
  } catch {
    // Windows does not map POSIX modes; the file is public by design.
  }
}

function printUsage() {
  console.log(
    "Usage: node scripts/release/keygen.mjs --private-out <outside-repo.pem> " +
      "[--policy <policy.json>] [--owner <account>] [--force] [--json]"
  );
}

function keygen(opts) {
  if (opts.privateOut === undefined) {
    throw new Error("--private-out is required");
  }
  const loaded = loadPolicy(opts.policy);
  const publicPath = path.join(REPO_ROOT, loaded.releaseKey.publicKeyPath);
  const privatePath = path.resolve(opts.privateOut);

  if (privatePath === publicPath) {
    throw new Error("private and public key paths must differ");
  }
  if (process.platform !== "win32" && opts.owner !== undefined) {
    throw new Error("--owner is only supported on Windows");
  }
  if (opts.owner !== undefined && opts.owner.length === 0) {
    throw new Error("--owner must not be empty");
  }

  const { parent, parentExisted } = validatePrivatePath(privatePath);

  if (!opts.force && fs.existsSync(privatePath)) {
    throw new Error(
      "private key already exists; pass --force only to overwrite deliberately"
    );
  }
  if (!opts.force && fs.existsSync(publicPath)) {
    throw new Error(
      `public key already exists at ${loaded.releaseKey.publicKeyPath}; ` +
        "pass --force only to rotate deliberately"
    );
  }
  if (fs.existsSync(privatePath) && fs.statSync(privatePath).isDirectory()) {
    throw new Error("private key path is a directory");
  }
  if (fs.existsSync(publicPath) && fs.statSync(publicPath).isDirectory()) {
    throw new Error("public key path is a directory");
  }

  const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
  const privatePem = privateKey.export({ type: "pkcs8", format: "pem" });
  const publicPem = publicKey.export({ type: "spki", format: "pem" });
  const keyId = publicKeyId(publicKey, loaded.signature.keyIdPrefix);

  let privateWritten = false;
  let publicWritten = false;
  try {
    fs.writeFileSync(privatePath, privatePem, {
      mode: 0o600,
      flag: opts.force ? "w" : "wx",
    });
    privateWritten = true;

    // Verify the on-disk private half parses and matches the generated public
    // half before any ACL is applied. The bytes are never printed.
    const parsed = crypto.createPrivateKey(fs.readFileSync(privatePath, "utf8"));
    const parsedPublic = crypto.createPublicKey(parsed);
    if (publicKeyId(parsedPublic, loaded.signature.keyIdPrefix) !== keyId) {
      throw new Error("written private key does not match the generated key");
    }

    const acl = hardenPrivateKey(privatePath, opts);

    writePublicKey(publicPath, publicPem);
    publicWritten = true;
    const publicOnDisk = crypto.createPublicKey(
      fs.readFileSync(publicPath, "utf8")
    );
    if (publicKeyId(publicOnDisk, loaded.signature.keyIdPrefix) !== keyId) {
      throw new Error("written public key does not match the generated key");
    }

    // Harden the directory only when this run created it. An existing
    // directory is left alone so unrelated secrets are not affected.
    let directoryAcl = "existing (not changed)";
    if (!parentExisted) {
      hardenPrivateDirectory(parent, acl.owner);
      directoryAcl = process.platform === "win32" ? "owner-only" : "0700";
    }

    return {
      algorithm: "Ed25519",
      publicKeyPath: loaded.releaseKey.publicKeyPath,
      keyId,
      fingerprint: keyId,
      privateKeyStored: true,
      privateKeyOutsideRepo: true,
      privateKeyContentPrinted: false,
      privateKeyPathPrinted: false,
      privateKeyAcl: acl.acl,
      privateKeyOwner: acl.owner,
      privateKeyAclVerified: acl.verified,
      privateKeyDirectoryAcl: directoryAcl,
      policy: repoRelative(loaded.path),
      policyKeyId: loaded.releaseKey.keyId,
      policyKeyIdMatches:
        loaded.releaseKey.keyId === null
          ? null
          : loaded.releaseKey.keyId === keyId,
      policyUpdateRequired: loaded.releaseKey.keyId !== keyId,
      result: "PASS",
    };
  } catch (error) {
    if (publicWritten) {
      try {
        fs.rmSync(publicPath, { force: true });
      } catch {
        // Keep the original error; the operator can inspect the path.
      }
    }
    if (privateWritten) {
      try {
        fs.rmSync(privatePath, { force: true });
      } catch {
        // The ACL may already be owner-only; the original error is retained.
      }
    }
    throw error;
  }
}

function main(argv) {
  if (argv.length === 0 || argv.includes("--help") || argv.includes("-h")) {
    printUsage();
    return 0;
  }
  const opts = parseArgs(argv, {
    defaults: {
      policy: DEFAULT_POLICY,
      json: false,
      force: false,
    },
    flags: {
      "--json": "json",
      "--force": "force",
    },
    values: {
      "--policy": "policy",
      "--private-out": "privateOut",
      "--owner": "owner",
    },
  });
  const result = keygen(opts);
  if (opts.json) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log("mail-fabric release provenance key");
    console.log("algorithm: Ed25519");
    console.log(`public key: ${result.publicKeyPath}`);
    console.log(`fingerprint: ${result.fingerprint}`);
    console.log(
      "private key: stored outside the repository (content and path are not printed)"
    );
    console.log(
      `private key ACL: ${result.privateKeyAcl} (verified); owner ${result.privateKeyOwner}`
    );
    console.log(`policy key id: ${result.policyKeyId ?? "null"}`);
    if (result.policyUpdateRequired) {
      console.log(
        `action: set releaseKey.keyId to ${result.keyId} and commit the public key`
      );
    } else {
      console.log("action: policy key id already matches");
    }
    console.log("result: PASS");
  }
  return 0;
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

export { keygen };
