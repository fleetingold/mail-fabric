// Minimal local transport server (P2/WSS transport profile, docs/transport-v0.md).
// The frame codec, hello/version handshake, certificate/SAK chain admission,
// timestamp/replay checks, ack frames and the one-fsync dedup+spool journal are
// shared by every binding:
//   loopback-ipc (tcp://127.0.0.1:<port>)   TLS off, raw frames
//   loopback-tls (tls://127.0.0.1:<port>)   TLS on, raw frames
//   ws           (ws://127.0.0.1:<port>/mf) WebSocket, TLS off
//   wss          (wss://127.0.0.1:<port>/mf) WebSocket over TLS
//   named-pipe   (pipe://<name>, Windows)   TLS not layered
//   unix-socket  (unix://<path>, POSIX)     TLS not layered
//
// Scope limits, stated so they are not mistaken for conformance:
//   - TLS protects the channel; mTLS is opt-in via `--tls-client-ca`, which
//     makes a currently valid client certificate chained to that CA mandatory.
//     Without it the envelope signature + certificate/SAK chain remains the
//     identity proof;
//   - the Windows named pipe is tightened after listen() with an explicit DACL
//     for the current user and LOCAL SYSTEM (no Everyone/anonymous/remote);
//     Node has no create-time SECURITY_ATTRIBUTES API, so there is a short
//     post-listen window before the DACL is applied;
//   - no peer/topic/principal policy or role checks;
//   - no revocation distribution beyond the caller-supplied trust file.
//
// Test-only crash injection: MF_TRANSPORT_CRASH_BEFORE_APPEND=1 exits 98 just
// before the journal append; MF_TRANSPORT_CRASH_AFTER_APPEND=1 exits 99 after
// the fsynced append and before the ack. They exist to prove crash recovery and
// are never enabled by production/default code.

import net from "node:net";
import tls from "node:tls";
import fs from "node:fs";
import crypto from "node:crypto";
import { FrameDecoder, encodeFrame } from "./frame.mjs";
import { ackFrame, errorFrame, timestamp } from "./errors.mjs";
import { Journal } from "./journal.mjs";
import { journalPolicyHasRetention, loadJournalPolicy } from "./journal-policy.mjs";
import { admitEnvelope, isRealm } from "./envelope.mjs";
import { BROKER_ID } from "./status.mjs";
import { parseEndpoint, canonicalEndpoint } from "./endpoints.mjs";
import { BINDINGS, TransportNotImplementedError, TransportConfigError } from "./bindings.mjs";
import { TrustStore, loadTrustFile } from "./trust.mjs";
import { loadCaFile, loadServerMaterial, serverTlsOptions, serverTlsInfo, tlsInfoOf } from "./tls.mjs";
import { hardenNamedPipeAcl } from "./pipe-acl.mjs";
import { acceptWebSocket } from "./websocket.mjs";
import { createPolicyGate } from "./policy-gate.mjs";
import { createInboundGrantVerifier } from "./peer-grants.mjs";
import { createQuotaGate, quotaDecisionMessage, QUOTA_MODES } from "./quota-gate.mjs";
import { POLICY_MODES } from "../policy.mjs";
import { loadKeyringFile } from "../rik/keyring.mjs";
import {
  ANNOUNCE_MODES,
  announceCapabilities,
  handleAnnounceEnvelope,
  isAnnounceEnvelope,
} from "../rik/wire.mjs";

const HANDSHAKE_VERSION = { min: 0, max: 0 };

function connectionId(socket, binding) {
  const peer = `${socket.remoteAddress ?? "local"}:${socket.remotePort ?? 0}:${binding}`;
  return `sha256:${crypto
    .createHash("sha256")
    .update(`${peer}:${crypto.randomBytes(8).toString("hex")}`)
    .digest("hex")}`;
}

function helloFrame(impl, capabilities, realm, transport) {
  return {
    type: "hello",
    v: 0,
    version: HANDSHAKE_VERSION,
    impl,
    capabilities,
    realm,
    transport,
  };
}

function intersects(version) {
  if (!version || typeof version !== "object") return null;
  const { min, max } = version;
  if (!Number.isInteger(min) || !Number.isInteger(max) || min > max) return null;
  const low = Math.max(min, HANDSHAKE_VERSION.min);
  const high = Math.min(max, HANDSHAKE_VERSION.max);
  if (low > high) return null;
  return { min: low, max: high };
}

function prepareUnixSocketPath(socketPath) {
  try {
    const stats = fs.lstatSync(socketPath);
    if (!stats.isSocket()) {
      throw new Error(`unix socket path exists and is not a socket: ${socketPath}`);
    }
    fs.unlinkSync(socketPath);
  } catch (err) {
    if (err.code !== "ENOENT") throw err;
  }
}

function crashAfterAppendEnabled() {
  return process.env.MF_TRANSPORT_CRASH_AFTER_APPEND === "1";
}

function crashBeforeAppendEnabled() {
  return process.env.MF_TRANSPORT_CRASH_BEFORE_APPEND === "1";
}

// `--tls` upgrades a plain TCP/WebSocket endpoint to its TLS scheme. TLS over a
// named pipe or Unix socket is not defined; refuse instead of pretending.
function applyTlsFlag(endpoint, enabled) {
  if (!enabled) return endpoint;
  if (endpoint.startsWith("tls://") || endpoint.startsWith("wss://")) return endpoint;
  if (endpoint.startsWith("tcp://")) return `tls://${endpoint.slice("tcp://".length)}`;
  if (endpoint.startsWith("ws://")) return `wss://${endpoint.slice("ws://".length)}`;
  throw new TransportConfigError(
    `TLS is not defined over ${endpoint.split("://")[0]}://; use tls:// or wss://`,
    "E_UNSUPPORTED"
  );
}

export async function startServer({
  listen = null,
  binding = null,
  trust = null,
  trustFile = null,
  stateDir,
  realm = "local",
  broker = BROKER_ID,
  capabilities = ["ack", "dedup", "spool", "cert-chain", "replay-cache", "tls", "wss"],
  tls: tlsFlag = false,
  tlsCert = null,
  tlsKey = null,
  tlsClientCa = null,
  journalPolicy = null,
  journalPolicyFile = null,
  policyMode = "off",
  policyStateDir = null,
  requiredCapabilities = [],
  // Local quota/rate-limit gate. `off` keeps the v0 transport unchanged; in
  // `enforce` the local quota store (quota.json/quota-config.json) is required
  // and any missing/corrupt/unlocked state fails closed as E_UNAVAILABLE.
  quotaMode = "off",
  quotaStateDir = null,
  quotaLockTimeoutMs = undefined,
  quotaLockStaleMs = undefined,
  // RIK wire announcements (docs/rik-wire-design-20261213.md). `off` keeps the
  // v0 transport unchanged; `observe` verifies and audits a would-apply plan but
  // never writes the confirmed peer-grant store.
  announceMode = "off",
  announceStateDir = null,
  // Optional `mf-rik-keyring/1` (path or already-loaded document). It extends
  // RIK signature verification from the trust pin to the rotation chain; absent
  // means the M1.2 single-pin behavior.
  rikKeyring = null,
  rikKeyringFile = null,
  now = () => new Date(),
} = {}) {
  if (binding !== null) {
    const entry = BINDINGS[binding];
    if (!entry) throw new TransportNotImplementedError(String(binding), "unknown binding");
    if (entry.status !== "IMPLEMENTED") throw new TransportNotImplementedError(binding, entry.note);
  }
  if (!trust) {
    if (!trustFile) throw new Error("--trust <file> is required (certificate/SAK chain trust store)");
    trust = loadTrustFile(trustFile);
  }
  if (!(trust instanceof TrustStore)) throw new Error("trust must be a TrustStore");
  if (typeof stateDir !== "string" || stateDir.length === 0) throw new Error("--state-dir is required");
  if (!isRealm(realm)) throw new Error("--realm must match ^[a-z][a-z0-9-]{2,31}$");
  if (!POLICY_MODES.includes(policyMode)) {
    throw new Error(`--policy-mode must be ${POLICY_MODES.join(", ")}`);
  }
  if (!QUOTA_MODES.includes(quotaMode)) {
    throw new Error(`--quota-mode must be ${QUOTA_MODES.join(" or ")}`);
  }
  if (!ANNOUNCE_MODES.includes(announceMode)) {
    throw new Error(`--announce-mode must be ${ANNOUNCE_MODES.join(" or ")}`);
  }
  if (rikKeyring !== null && rikKeyringFile !== null) {
    throw new Error("pass either rikKeyring or rikKeyringFile, not both");
  }
  if (rikKeyring === null && rikKeyringFile !== null) {
    rikKeyring = loadKeyringFile(rikKeyringFile, { trust, now: timestamp(now()) });
  }
  const announceDir = announceStateDir === null ? stateDir : announceStateDir;
  // The quota gate reads the same local store the `mf-quota`/`quota-cli` commands
  // write, so an operator configures one directory. It is inert in `off`.
  const quotaDir = quotaStateDir === null ? stateDir : quotaStateDir;
  const quotaGate = createQuotaGate({
    mode: quotaMode,
    stateDir: quotaDir,
    realm,
    lockTimeoutMs: quotaLockTimeoutMs,
    lockStaleMs: quotaLockStaleMs,
    now,
  });
  // The gate reads the realm registry from the same state directory and writes
  // the enforcement audit there. In `off` it is inert (the evaluator returns
  // before any registry read), so existing v0 deployments are unaffected.
  const gateDir = policyStateDir === null ? stateDir : policyStateDir;
  const policyGate = createPolicyGate({
    mode: policyMode,
    realm,
    stateDir: gateDir,
    requiredCapabilities,
    inboundGrantVerifier: createInboundGrantVerifier({ stateDir: gateDir, realm, trust, now, rikKeyring }),
    now,
  });
  // Only a policy-enabled listener may claim policy/1. Advertising it in `off`
  // would let a sender believe a policy envelope was understood while the
  // receiver is deliberately ignoring it (the silent-downgrade channel R2/R4
  // exist to close). The declared set is returned so tests and the ready line
  // can prove what this process actually offered.
  const advertisedCapabilities = Array.isArray(capabilities) ? capabilities.slice() : [];
  if (policyMode !== "off" && !advertisedCapabilities.includes("policy/1")) {
    advertisedCapabilities.push("policy/1");
  }
  // Announcement capabilities are only claimed when the receiver is willing to
  // parse them: an off receiver must not look like it understood a control
  // message (same silent-downgrade guard as policy/1).
  for (const capability of announceCapabilities(announceMode)) {
    if (!advertisedCapabilities.includes(capability)) advertisedCapabilities.push(capability);
  }

  let endpoint = listen;
  if (endpoint === null) {
    if (binding !== null && binding !== "loopback-ipc") {
      throw new Error(`--listen is required for binding ${binding}`);
    }
    endpoint = "tcp://127.0.0.1:0";
  }
  endpoint = applyTlsFlag(endpoint, tlsFlag);
  const parsed = parseEndpoint(endpoint);
  if (binding !== null && parsed.binding !== binding) {
    throw new Error(`endpoint ${endpoint} is ${parsed.binding}, not ${binding}`);
  }
  if (parsed.secure) {
    if (!tlsCert || !tlsKey) {
      throw new TransportConfigError(
        `${parsed.binding} requires --tls-cert <pem> and --tls-key <pem>`,
        "E_TLS_CONFIG"
      );
    }
  } else if (tlsCert || tlsKey) {
    throw new TransportConfigError(
      "TLS material was supplied but the endpoint is not TLS; use tls:// or wss://",
      "E_TLS_CONFIG"
    );
  } else if (tlsClientCa) {
    throw new TransportConfigError(
      "--tls-client-ca was supplied but the endpoint is not TLS; mTLS requires tls:// or wss://",
      "E_TLS_CONFIG"
    );
  }
  const material = parsed.secure ? loadServerMaterial({ certFile: tlsCert, keyFile: tlsKey }) : null;
  // A client CA turns the listener into an mTLS endpoint: no client
  // certificate, an untrusted chain, an expired certificate or a self-signed
  // certificate is rejected during the TLS handshake, before the mf hello.
  const clientCa = parsed.secure && tlsClientCa ? loadCaFile(tlsClientCa, "TLS client CA") : null;
  if (parsed.kind === "unix") prepareUnixSocketPath(parsed.path);

  const policy = journalPolicy ?? (journalPolicyFile ? loadJournalPolicy(journalPolicyFile) : null);
  const journal = Journal.open(stateDir, {
    replayTtlMs: trust.defaults.replay_ttl_seconds * 1000,
    replayCapacity: trust.defaults.replay_capacity,
    now: now(),
    policy,
  });
  if (journalPolicyHasRetention(journal.policy)) {
    // Retention/compaction never runs silently: it is applied at open only when
    // the policy explicitly sets retention.apply_on_open. Otherwise the ready
    // line carries the dry-run plan and an operator must run
    // `transport-journal-maintain --apply`.
    const maintenance = journal.maintain({
      apply: journal.policy.retention.apply_on_open,
      now: now(),
    });
    if (journal.policy.retention.apply_on_open && !maintenance.ok) {
      const details = maintenance.applied.errors.map((error) => `${error.operation}:${error.message}`).join("; ");
      throw new Error(`journal maintenance failed: ${details || "unknown error"}`);
    }
  }

  const sockets = new Set();

  const handleConnection = (socket, tlsInfo) => {
    sockets.add(socket);
    if (parsed.kind === "tcp" && typeof socket.setNoDelay === "function") socket.setNoDelay(true);
    const cid = connectionId(socket, parsed.binding);
    let stage = "hello";
    let closed = false;
    // Capabilities the peer declared in its hello. R2 uses exactly this set: an
    // endpoint that did not declare `policy/1` cannot have its policy honoured.
    let peerCapabilities = [];

    const send = (frame) => {
      if (closed || socket.destroyed) return;
      try {
        socket.write(encodeFrame(frame));
      } catch {
        close();
      }
    };
    const close = () => {
      if (closed) return;
      closed = true;
      sockets.delete(socket);
      socket.end();
    };

    const onFrame = (frame, meta = {}) => {
      try {
        if (stage === "hello") {
          if (frame.type !== "hello") {
            send(errorFrame("E_PROTO", "first frame must be hello", { connectionId: cid }));
            close();
            return;
          }
          if (frame.v !== 0) {
            send(errorFrame("E_VERSION", "unsupported transport major version", { connectionId: cid }));
            close();
            return;
          }
          const negotiated = intersects(frame.version);
          if (!negotiated) {
            send(errorFrame("E_VERSION", "no protocol version intersection", { connectionId: cid }));
            close();
            return;
          }
          stage = "ready";
          peerCapabilities = Array.isArray(frame.capabilities)
            ? frame.capabilities.filter((item) => typeof item === "string")
            : [];
          send(helloFrame("node", advertisedCapabilities, realm, { binding: parsed.binding, tls: tlsInfo }));
          return;
        }

        if (frame.type === "hello") {
          send(errorFrame("E_PROTO", "hello was already negotiated", { connectionId: cid }));
          close();
          return;
        }
        if (frame.type !== "envelope") {
          send(errorFrame("E_UNSUPPORTED", `unsupported frame type: ${String(frame.type)}`, { connectionId: cid }));
          close();
          return;
        }

        const at = now();
        const envelopeBytes = meta.capturedBytes?.envelope ?? null;
        const admitted = admitEnvelope(frame.envelope, trust, { now: at, envelopeBytes });
        if (!admitted.ok && admitted.kind === "frame") {
          send(errorFrame(admitted.code, admitted.message, { connectionId: cid }));
          close();
          return;
        }
        if (!admitted.ok) {
          send(ackFrame(frame.envelope.id, "rejected", admitted.code, { realm, broker, streamId: frame.stream_id, now: at }));
          return;
        }

        // RIK wire control plane. The reserved destination is consumed by the
        // broker, never delivered, and skips the realm policy/quota gates (a
        // `topic=peer` control message is not a data message). Envelope dedup
        // still runs through the journal so a replayed envelope is answered
        // with `duplicate`/`E_REPLAY` before the announcement is re-evaluated.
        if (isAnnounceEnvelope(frame.envelope)) {
          if (crashBeforeAppendEnabled()) process.exit(98);
          let controlAppend;
          try {
            const options = trust.optionsFor(admitted.originRealm);
            controlAppend = journal.accept({
              originRealm: admitted.originRealm,
              msgId: admitted.msgId,
              keyId: admitted.keyId,
              nonce: admitted.nonce,
              envelope: frame.envelope,
              receivedAt: timestamp(at),
              now: at,
              replayTtlMs: options.replay_ttl_seconds * 1000,
              replayCapacity: options.replay_capacity,
            });
          } catch (err) {
            send(errorFrame("E_INTERNAL", `journal append failed: ${err.message}`, { connectionId: cid }));
            close();
            return;
          }
          if (controlAppend.replay) {
            send(ackFrame(admitted.msgId, "rejected", "E_REPLAY", { realm, broker, streamId: frame.stream_id, now: at }));
            return;
          }
          if (crashAfterAppendEnabled() && !controlAppend.duplicate) process.exit(99);
          if (controlAppend.duplicate) {
            send(ackFrame(admitted.msgId, "duplicate", null, { realm, broker, streamId: frame.stream_id, now: at }));
            return;
          }
          const result = handleAnnounceEnvelope({
            envelope: frame.envelope,
            stateDir,
            announceStateDir: announceDir,
            realm,
            trust,
            mode: announceMode,
            now: timestamp(at),
            rikKeyring,
          });
          send(
            ackFrame(admitted.msgId, result.state, result.code, {
              realm,
              broker,
              streamId: frame.stream_id,
              now: at,
              detail: result.detail,
            })
          );
          return;
        }

        // Policy gate (off/observe/enforce). Runs after signature/trust admission
        // and before the journal append, so a denied envelope is never persisted
        // and never delivered. `would-deny` (observe) returns allowed=true and
        // falls through with only the audit record written.
        if (policyGate.mode !== "off") {
          const decision = policyGate.evaluate({
            envelope: frame.envelope,
            direction: "receive",
            peerCapabilities,
          });
          if (!decision.allowed) {
            send(
              ackFrame(admitted.msgId, "rejected", decision.code, {
                realm,
                broker,
                streamId: frame.stream_id,
                now: at,
              })
            );
            return;
          }
        }

        // Quota gate. Runs after signature/trust admission (and after the policy
        // gate) and before the journal append: a rate-limited envelope is neither
        // persisted nor delivered, and the decision is reported in the existing
        // §9 error frame (retryable + retry_after_ms). The connection stays open
        // so the sender can retry after retry_after_ms without a reconnect.
        if (quotaGate.mode !== "off") {
          const decision = quotaGate.evaluate({
            envelope: frame.envelope,
            direction: "receive",
            hello: { realm },
          });
          if (!decision.allowed) {
            send(
              errorFrame(decision.code, quotaDecisionMessage(decision), {
                retryAfterMs: decision.retry_after_ms,
                connectionId: cid,
                now: at,
              })
            );
            return;
          }
        }

        if (crashBeforeAppendEnabled()) {
          // Simulated crash after admission, before the journal append.
          process.exit(98);
        }

        let appended;
        try {
          const options = trust.optionsFor(admitted.originRealm);
          appended = journal.accept({
            originRealm: admitted.originRealm,
            msgId: admitted.msgId,
            keyId: admitted.keyId,
            nonce: admitted.nonce,
            envelope: frame.envelope,
            receivedAt: timestamp(at),
            now: at,
            replayTtlMs: options.replay_ttl_seconds * 1000,
            replayCapacity: options.replay_capacity,
          });
        } catch (err) {
          send(errorFrame("E_INTERNAL", `journal append failed: ${err.message}`, { connectionId: cid }));
          close();
          return;
        }
        if (appended.replay) {
          send(ackFrame(admitted.msgId, "rejected", "E_REPLAY", { realm, broker, streamId: frame.stream_id, now: at }));
          return;
        }
        if (crashAfterAppendEnabled() && !appended.duplicate) {
          // Simulated crash after the fsynced append, before the ack.
          process.exit(99);
        }
        send(
          ackFrame(admitted.msgId, appended.duplicate ? "duplicate" : "accepted", null, {
            realm,
            broker,
            streamId: frame.stream_id,
            now: at,
          })
        );
      } catch (err) {
        send(errorFrame("E_INTERNAL", `transport handler failed: ${err.message}`, { connectionId: cid }));
        close();
      }
    };

    const decoder = new FrameDecoder(onFrame, (err) => {
      send(errorFrame(err.code ?? "E_PROTO", err.message, { connectionId: cid }));
      close();
    });

    socket.on("data", (chunk) => decoder.push(chunk));
    socket.on("error", () => {
      closed = true;
      sockets.delete(socket);
    });
    socket.on("close", () => {
      closed = true;
      sockets.delete(socket);
    });
  };

  const handleWebSocket = async (socket, tlsInfo) => {
    sockets.add(socket);
    try {
      const stream = await acceptWebSocket(socket, { path: parsed.path });
      sockets.delete(socket);
      stream.remoteAddress = socket.remoteAddress;
      stream.remotePort = socket.remotePort;
      handleConnection(stream, tlsInfo);
    } catch {
      if (!socket.destroyed) socket.destroy();
    }
  };

  let server;
  const tlsOptions = material ? serverTlsOptions(material, { clientCa }) : null;
  if (parsed.kind === "ws") {
    server = net.createServer({ allowHalfOpen: false }, (socket) => {
      void handleWebSocket(socket, { active: false });
    });
  } else if (parsed.kind === "wss") {
    server = tls.createServer(tlsOptions, (socket) => {
      void handleWebSocket(socket, tlsInfoOf(socket));
    });
    server.on("tlsClientError", (err, socket) => {
      if (socket && !socket.destroyed) socket.destroy();
    });
  } else if (parsed.kind === "tls") {
    server = tls.createServer(tlsOptions, (socket) => {
      handleConnection(socket, tlsInfoOf(socket));
    });
    server.on("tlsClientError", (err, socket) => {
      if (socket && !socket.destroyed) socket.destroy();
    });
  } else {
    server = net.createServer({ allowHalfOpen: false }, (socket) => {
      handleConnection(socket, { active: false });
    });
  }

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    if (parsed.kind === "tcp" || parsed.kind === "tls" || parsed.kind === "ws" || parsed.kind === "wss") {
      server.listen({ host: parsed.host, port: parsed.port, backlog: 4096 }, resolve);
    } else {
      server.listen(parsed.path, resolve);
    }
  });
  if (parsed.kind === "pipe") {
    // Harden after the pipe exists, then verify the live DACL. A failure here
    // is fatal: never keep serving a pipe with the process default DACL.
    try {
      await hardenNamedPipeAcl(parsed.path);
    } catch (err) {
      await new Promise((resolve) => server.close(() => resolve()));
      throw err;
    }
  }
  const actual = server.address();
  const actualEndpoint = canonicalEndpoint(parsed, actual.port);

  return {
    endpoint: actualEndpoint,
    binding: parsed.binding,
    tls: material ? serverTlsInfo(material, { clientCaCount: clientCa?.count ?? 0 }) : { active: false },
    policy: { mode: policyMode, capabilities: advertisedCapabilities.slice() },
    quota: { mode: quotaMode, state_dir: quotaDir },
    announce: (() => {
      const status = {
        mode: announceMode,
        state_dir: announceDir,
        capabilities: announceCapabilities(announceMode),
      };
      if (rikKeyring !== null) {
        const realms = [...rikKeyring.realms.keys()].sort();
        status.keyring = {
          realms,
          active: Object.fromEntries(realms.map((name) => [name, rikKeyring.realms.get(name).activeKeyId])),
        };
      }
      return status;
    })(),
    journal,
    trust,
    server,
    async close() {
      for (const socket of sockets) socket.destroy();
      sockets.clear();
      await new Promise((resolve) => server.close(() => resolve()));
      if (parsed.kind === "unix") {
        try {
          fs.rmSync(parsed.path, { force: true });
        } catch {
          // Best-effort cleanup of our own socket path; never fail a close on it.
        }
      }
    },
  };
}
