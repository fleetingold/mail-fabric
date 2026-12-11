// Generate L3-style transport fixtures on Linux using the repo's test-only
// helpers (packages/core/conformance/l3/fixtures.mjs: makeRik/makeIdentity/
// writeTrustFile/makeEnvelope). Synthetic ephemeral keys only; no key store,
// mailbox, role or credential file is read.
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const repo = process.env.MF_REPO;
const out = process.env.MF_OUT;
if (!repo || !out) {
  console.error("MF_REPO and MF_OUT are required");
  process.exit(2);
}
const fixtures = await import(
  pathToFileURL(path.join(repo, "packages/core/conformance/l3/fixtures.mjs")).href
);
const rik = fixtures.makeRik("wsl-a", "rik-wsl-a-20261211");
const identity = fixtures.makeIdentity({
  rik,
  subject: { kind: "session", id: fixtures.SESSION_ID },
});
const trustFile = fixtures.writeTrustFile(out, [rik]);

function envelope(body) {
  return fixtures.makeEnvelope(identity, {
    body,
    to: { realm: "wsl-b", kind: "role", id: "ops" },
  });
}

const nodeToGo = envelope("wsl linux: node-client -> go-server");
const goToNode = envelope("wsl linux: go-client -> node-server");
const nodeToGoFile = path.join(out, "node-to-go.json");
const goToNodeFile = path.join(out, "go-to-node.json");
fs.writeFileSync(nodeToGoFile, `${JSON.stringify(nodeToGo)}\n`, "utf8");
fs.writeFileSync(goToNodeFile, `${JSON.stringify(goToNode)}\n`, "utf8");

const meta = {
  protocol: "mf/1.0.0",
  wire: "mf/0",
  realm: "wsl-a",
  server_realm: "wsl-b",
  rik_key_id: rik.keyId,
  rik_fingerprint: rik.fingerprint,
  from_key_id: identity.keyId,
  trust_file: trustFile,
  node_to_go: { file: nodeToGoFile, id: nodeToGo.id, nonce: nodeToGo.nonce },
  go_to_node: { file: goToNodeFile, id: goToNode.id, nonce: goToNode.nonce },
  generated_at: new Date().toISOString(),
};
fs.writeFileSync(path.join(out, "fixtures-meta.json"), `${JSON.stringify(meta, null, 2)}\n`, "utf8");
console.log(JSON.stringify({ ok: true, trust_file: trustFile, node_to_go: nodeToGo.id, go_to_node: goToNode.id }));
