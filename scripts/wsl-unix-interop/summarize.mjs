// Summarize the WSL/Linux AF_UNIX interop run from raw evidence files.
// Read-only: reads <raw-dir>, writes summary.json into <out-dir>.
import fs from "node:fs";
import path from "node:path";

const root = process.argv[2];
const outDir = process.argv[3];
if (!root || !outDir) {
  console.error("usage: summarize.mjs <raw-dir> <out-dir>");
  process.exit(2);
}

const checks = [];
function add(name, ok, detail) {
  checks.push({ name, ok: !!ok, detail: detail === undefined ? null : detail });
}
function readJson(name) {
  return JSON.parse(fs.readFileSync(path.join(root, name), "utf8"));
}
function readText(name) {
  return fs.readFileSync(path.join(root, name), "utf8");
}
function group(prefix, fn) {
  try {
    fn();
  } catch (err) {
    add(`${prefix}.error`, false, String((err && err.message) || err));
  }
}
function readyLine(text) {
  const line = text
    .split(/\r?\n/)
    .find((value) => value.startsWith("MF_TRANSPORT_READY "));
  if (!line) throw new Error("no MF_TRANSPORT_READY line");
  return JSON.parse(line.slice("MF_TRANSPORT_READY ".length));
}
function payloadOf(value) {
  return value?.ack?.payload ?? {};
}
function spoolItems(value) {
  return Array.isArray(value?.items) ? value.items : [];
}
function journalLines(name) {
  const match = /^\s*(\d+)/.exec(readText(name));
  if (!match) throw new Error(`cannot parse ${name}`);
  return Number(match[1]);
}

const interop = {
  node_server_go_client: { accepted: false, duplicate: false },
  go_server_node_client: { accepted: false, duplicate: false },
  node_linux_status: "NOT_RUN",
  go_linux_status: "NOT_RUN",
};

group("node.status", () => {
  const status = readJson("node-status.json");
  add("node.status.protocol", status.protocol === "mf/0", status.protocol);
  add("node.status.impl", status.impl === "node", status.impl);
  add("node.status.platform", status.platform === "linux", status.platform);
  add(
    "node.status.unix-socket",
    status.bindings?.["unix-socket"]?.status === "IMPLEMENTED",
    status.bindings?.["unix-socket"]?.status
  );
  add(
    "node.status.named-pipe",
    status.bindings?.["named-pipe"]?.status === "NOT_IMPLEMENTED",
    status.bindings?.["named-pipe"]?.status
  );
  add("node.status.quic", status.bindings?.quic?.status === "NOT_IMPLEMENTED", status.bindings?.quic?.status);
  interop.node_linux_status = status.bindings?.["unix-socket"]?.status ?? "NOT_RUN";
});

group("go.status", () => {
  const status = readJson("go-status.json");
  add("go.status.protocol", status.protocol === "mf/0", status.protocol);
  add("go.status.impl", status.impl === "go", status.impl);
  add("go.status.platform", status.platform === "linux", status.platform);
  add(
    "go.status.unix-socket",
    status.bindings?.["unix-socket"]?.status === "IMPLEMENTED",
    status.bindings?.["unix-socket"]?.status
  );
  add(
    "go.status.named-pipe",
    status.bindings?.["named-pipe"]?.status === "NOT_IMPLEMENTED",
    status.bindings?.["named-pipe"]?.status
  );
  interop.go_linux_status = status.bindings?.["unix-socket"]?.status ?? "NOT_RUN";
});

let meta = null;
let nodeToGo = null;
let goToNode = null;
group("fixtures", () => {
  meta = readJson("fixtures-meta.json");
  nodeToGo = readJson("node-to-go.json");
  goToNode = readJson("go-to-node.json");
  add("fixtures.protocol", meta.protocol === "mf/1.0.0", meta.protocol);
  add("fixtures.wire", meta.wire === "mf/0", meta.wire);
  add("fixtures.realms", meta.realm === "wsl-a" && meta.server_realm === "wsl-b", `${meta.realm}->${meta.server_realm}`);
  add("fixtures.node-to-go.id", typeof nodeToGo.id === "string" && nodeToGo.id === meta.node_to_go?.id, nodeToGo.id);
  add("fixtures.go-to-node.id", typeof goToNode.id === "string" && goToNode.id === meta.go_to_node?.id, goToNode.id);
  add("fixtures.envelope.cert", Boolean(nodeToGo.cert?.sak_cert) && nodeToGo.cert?.rik_fingerprint === meta.rik_fingerprint);
  const trust = readJson("trust.json");
  add("fixtures.trust.pinned", trust.v === 0 && trust.realms?.["wsl-a"]?.rik_fingerprint === meta.rik_fingerprint);
  add("fixtures.generator.ok", readJson("gen-fixtures.out").ok === true);
});

group("caseA.go-server", () => {
  const ready = readyLine(readText("go-server.out"));
  add("A.ready.impl", ready.impl === "go", ready.impl);
  add("A.ready.binding", ready.binding === "unix-socket", ready.binding);
  add("A.ready.endpoint", String(ready.endpoint).startsWith("unix:///tmp/"), ready.endpoint);
  add("A.ready.trust", Array.isArray(ready.trust?.realms) && ready.trust.realms.includes("wsl-a"), JSON.stringify(ready.trust?.realms));
  add("A.socket.socket", readText("go-socket-stat.txt").includes("socket"), readText("go-socket-stat.txt").trim());
});

group("caseA.node-client", () => {
  const hello = readJson("node-hello-go.json");
  add("A.hello.ok", hello.ok === true);
  add("A.hello.server-impl", hello.hello?.impl === "go", hello.hello?.impl);
  add("A.hello.version", hello.hello?.v === 0 && hello.hello?.version?.max === 0, JSON.stringify(hello.hello?.version));
  add("A.hello.realm", hello.hello?.realm === "wsl-b", hello.hello?.realm);
  add("A.hello.cert-chain", (hello.hello?.capabilities ?? []).includes("cert-chain"), JSON.stringify(hello.hello?.capabilities));
  add("A.hello.client-capability", (hello.hello?.capabilities ?? []).includes("ack"));

  const first = readJson("node-send-1.json");
  add("A.send1.ok", first.ok === true);
  add("A.send1.type", first.ack?.type === "ack" && first.ack?.v === 0, first.ack?.type);
  add("A.send1.state", payloadOf(first).state === "accepted", payloadOf(first).state);
  add("A.send1.code", payloadOf(first).code === null, String(payloadOf(first).code));
  add("A.send1.broker", payloadOf(first).by?.broker === "mf-go", payloadOf(first).by?.broker);
  add("A.send1.realm", payloadOf(first).by?.realm === "wsl-b", payloadOf(first).by?.realm);
  add("A.send1.ack_for", payloadOf(first).ack_for === nodeToGo?.id, payloadOf(first).ack_for);
  interop.go_server_node_client.accepted = payloadOf(first).state === "accepted";

  const second = readJson("node-send-2.json");
  add("A.send2.state", payloadOf(second).state === "duplicate", payloadOf(second).state);
  add("A.send2.ack_for", payloadOf(second).ack_for === nodeToGo?.id, payloadOf(second).ack_for);
  interop.go_server_node_client.duplicate = payloadOf(second).state === "duplicate";
});

group("caseA.spool", () => {
  const viaNode = readJson("go-spool-node.json");
  const viaGo = readJson("go-spool-go.json");
  add("A.spool.via-node.items", spoolItems(viaNode).length === 1, spoolItems(viaNode).length);
  add("A.spool.via-go.items", spoolItems(viaGo).length === 1, spoolItems(viaGo).length);
  add("A.spool.envelope-id", spoolItems(viaNode)[0]?.msg_id === nodeToGo?.id, spoolItems(viaNode)[0]?.msg_id);
  add("A.journal.lines", journalLines("go-journal-lines.txt") === 1, journalLines("go-journal-lines.txt"));
});

group("caseB.node-server", () => {
  const ready = readyLine(readText("node-server.out"));
  add("B.ready.impl", ready.impl === "node", ready.impl);
  add("B.ready.binding", ready.binding === "unix-socket", ready.binding);
  add("B.ready.endpoint", String(ready.endpoint).startsWith("unix:///tmp/"), ready.endpoint);
  add("B.socket.socket", readText("node-socket-stat.txt").includes("socket"), readText("node-socket-stat.txt").trim());
});

group("caseB.go-client", () => {
  const hello = readJson("go-hello-node.json");
  add("B.hello.ok", hello.ok === true);
  add("B.hello.server-impl", hello.hello?.impl === "node", hello.hello?.impl);
  add("B.hello.version", hello.hello?.v === 0 && hello.hello?.version?.max === 0, JSON.stringify(hello.hello?.version));
  add("B.hello.realm", hello.hello?.realm === "wsl-b", hello.hello?.realm);
  add("B.hello.cert-chain", (hello.hello?.capabilities ?? []).includes("cert-chain"), JSON.stringify(hello.hello?.capabilities));

  const first = readJson("go-send-1.json");
  add("B.send1.ok", first.ok === true);
  add("B.send1.type", first.ack?.type === "ack" && first.ack?.v === 0, first.ack?.type);
  add("B.send1.state", payloadOf(first).state === "accepted", payloadOf(first).state);
  add("B.send1.code", payloadOf(first).code === null, String(payloadOf(first).code));
  add("B.send1.broker", payloadOf(first).by?.broker === "mf-node", payloadOf(first).by?.broker);
  add("B.send1.realm", payloadOf(first).by?.realm === "wsl-b", payloadOf(first).by?.realm);
  add("B.send1.ack_for", payloadOf(first).ack_for === goToNode?.id, payloadOf(first).ack_for);
  interop.node_server_go_client.accepted = payloadOf(first).state === "accepted";

  const second = readJson("go-send-2.json");
  add("B.send2.state", payloadOf(second).state === "duplicate", payloadOf(second).state);
  add("B.send2.ack_for", payloadOf(second).ack_for === goToNode?.id, payloadOf(second).ack_for);
  interop.node_server_go_client.duplicate = payloadOf(second).state === "duplicate";
});

group("caseB.spool", () => {
  const viaNode = readJson("node-spool-node.json");
  const viaGo = readJson("node-spool-go.json");
  add("B.spool.via-node.items", spoolItems(viaNode).length === 1, spoolItems(viaNode).length);
  add("B.spool.via-go.items", spoolItems(viaGo).length === 1, spoolItems(viaGo).length);
  add("B.spool.envelope-id", spoolItems(viaNode)[0]?.msg_id === goToNode?.id, spoolItems(viaNode)[0]?.msg_id);
  add("B.journal.lines", journalLines("node-journal-lines.txt") === 1, journalLines("node-journal-lines.txt"));
});

group("socket.types", () => {
  const text = readText("socket-types.txt");
  add("socket.go", /go\.sock:\s*socket/i.test(text), text.trim().split(/\r?\n/)[0]);
  add("socket.node", /node\.sock:\s*socket/i.test(text), text.trim().split(/\r?\n/)[1]);
});

const passed = checks.filter((check) => check.ok).length;
const failed = checks.length - passed;
const result = {
  ok: failed === 0,
  pass: passed,
  fail: failed,
  interop,
  checks,
  environment: {
    node: process.version,
    platform: process.platform,
    arch: process.arch,
    raw_dir: root,
    generated_at: new Date().toISOString(),
  },
};
fs.writeFileSync(path.join(outDir, "summary.json"), `${JSON.stringify(result, null, 2)}\n`, "utf8");
for (const check of checks) {
  const detail = check.detail === null ? "" : ` ${typeof check.detail === "string" ? check.detail : JSON.stringify(check.detail)}`;
  console.log(`${check.ok ? "PASS" : "FAIL"} ${check.name}${detail}`);
}
console.log(`SUMMARY pass=${passed} fail=${failed} ok=${failed === 0}`);
console.log(`INTEROP go-server/node-client accepted=${interop.go_server_node_client.accepted} duplicate=${interop.go_server_node_client.duplicate}; node-server/go-client accepted=${interop.node_server_go_client.accepted} duplicate=${interop.node_server_go_client.duplicate}`);
process.exit(failed === 0 ? 0 : 1);
