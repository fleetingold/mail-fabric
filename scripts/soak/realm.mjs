// Loopback-only test realm material for the soak runner.
//
// Reuses the synthetic primitives of scripts/win-a-test/lib.mjs (Ed25519 RIK, a
// bridge SAK, an ECDSA test CA with a 127.0.0.1 server leaf and a device client
// leaf) and adds the pieces a soak needs: a journal policy sized to the run, quota
// off, policy enforce, and no signer service (the runner signs in-process, so the
// measurement has one fewer hop and one fewer process to attribute).
//
// Everything is generated under the run directory. No production key, mailbox,
// DSH state, broker or port is read or touched; the realm name stays the test
// realm `win-a-test`.

import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import * as L from "../win-a-test/lib.mjs";
import { journalPolicyFor } from "./profile.mjs";

export const REALM = "win-a-test";
export const RIK_KEY_ID = "rik-win-a-test-soak-1";
export const SAK_KEY_ID = "sak-win-a-test-soak-bridge-1";

const RUN_ID_RE = /^[a-z0-9-]+$/;

export function assertRunId(value) {
  if (typeof value !== "string" || !RUN_ID_RE.test(value)) throw new Error(`unsafe run id: ${value}`);
  return value;
}

function runCli(args, { timeoutMs = 60_000 } = {}) {
  const result = spawnSync(process.execPath, args, {
    cwd: L.ROOT,
    encoding: "utf8",
    timeout: timeoutMs,
    windowsHide: true,
    maxBuffer: 16 * 1024 * 1024,
  });
  if (result.error) throw new Error(`cannot run ${path.basename(args[0])}: ${result.error.message}`);
  if (result.status !== 0) {
    throw new Error(`${args.slice(1, 2).join(" ")} exited ${result.status}: ${(result.stderr || result.stdout).slice(0, 800)}`);
  }
  return result;
}

function lastJsonLine(stdout) {
  const lines = String(stdout ?? "")
    .trim()
    .split(/\r?\n/)
    .filter(Boolean);
  for (let index = lines.length - 1; index >= 0; index -= 1) {
    const line = lines[index].trim();
    if (!line.startsWith("{")) continue;
    try {
      return JSON.parse(line);
    } catch {
      // keep scanning
    }
  }
  return null;
}

export function prepareRealm({ runId, runDir, profile }) {
  assertRunId(runId);
  const dirs = {
    run: runDir,
    keys: path.join(runDir, "keys"),
    tls: path.join(runDir, "tls"),
    broker: path.join(runDir, "broker"),
    logs: path.join(runDir, "logs"),
  };
  for (const dir of Object.values(dirs)) L.ensureDir(dir);

  const paths = {
    rik: path.join(dirs.keys, "rik.json"),
    identities: path.join(dirs.keys, "identities.json"),
    trust: path.join(dirs.run, "trust.json"),
    registry: path.join(dirs.broker, "registry.json"),
    policy_mode: path.join(dirs.broker, "policy-mode.json"),
    journal_policy: path.join(dirs.run, "journal-policy.json"),
    broker_log: path.join(dirs.logs, "broker.log"),
  };

  const rik = L.makeRik(REALM, RIK_KEY_ID);
  // The shared TLS fixture names its client leaf after the default bridge device id;
  // the soak envelope uses the same id so the listener's device binding matches.
  const deviceId = L.deviceIdFor();
  const bridge = L.makeSakIdentity({
    rik,
    subject: { kind: "device", id: deviceId },
    keyId: SAK_KEY_ID,
    capabilities: ["send"],
  });

  L.writeJson(paths.rik, L.rikForSigner(rik));
  L.writeJson(paths.identities, L.identityForSigner(bridge));
  L.writeJson(
    paths.trust,
    L.makeTrustDocument([
      { realm: rik.realm, rikKeyId: rik.keyId, rikPub: rik.publicKeyB64, rikFingerprint: rik.fingerprint },
    ])
  );
  const tls = L.createTlsMaterial(dirs.tls);
  if (tls.client.commonName !== deviceId) {
    throw new Error(`tls client CN ${tls.client.commonName} does not match envelope device ${deviceId}`);
  }
  paths.ca = tls.files.caFile;
  paths.server_cert = tls.files.serverCertFile;
  paths.server_key = tls.files.serverKeyFile;
  paths.client_cert = tls.files.clientCertFile;
  paths.client_key = tls.files.clientKeyFile;

  L.writeJson(paths.journal_policy, journalPolicyFor(profile), 0o644);

  runCli([L.REGISTRY_CLI, "init", "--state-dir", dirs.broker, "--realm", REALM]);
  runCli([
    L.NODE_MAIN,
    "transport-policy-mode",
    "--state-dir",
    dirs.broker,
    "--realm",
    REALM,
    "--mode",
    "enforce",
    "--actor",
    rik.keyId,
    "--trust",
    paths.trust,
    "--apply",
  ]);

  if (!fs.existsSync(paths.registry) || !fs.existsSync(paths.policy_mode)) {
    throw new Error("registry init or policy-mode switch did not produce its state file");
  }

  return {
    schema: "mf-soak-realm/1",
    realm: REALM,
    created_at: L.nowIso(),
    test_only: true,
    production: false,
    loopback: true,
    run_id: runId,
    run_dir: runDir,
    dirs,
    paths,
    device: { id: deviceId, kind: "device", key_id: bridge.keyId, uuid5_name: L.DEVICE_NAME },
    rik: { key_id: rik.keyId, fingerprint: rik.fingerprint },
    tls: {
      ca_fingerprint: tls.caFingerprint,
      server_fingerprint: tls.serverFingerprint,
      client_fingerprint: tls.clientFingerprint,
      client_cn: deviceId,
    },
    trust: { file: "trust.json", sha256: L.sha256File(paths.trust) },
    registry: { file: "registry.json", sha256: L.sha256File(paths.registry) },
    policy_mode: { file: "policy-mode.json", sha256: L.sha256File(paths.policy_mode) },
    journal_policy: {
      file: "journal-policy.json",
      sha256: L.sha256File(paths.journal_policy),
      document: journalPolicyFor(profile),
    },
    note: "synthetic keys under keys/ and tls/; never copied into evidence",
  };
}

export function loadIdentity(paths) {
  return L.loadIdentityForSigner(L.readJson(paths.identities));
}

export { L };
