import readline from "node:readline";
import { getManifest } from "./manifest.mjs";
import { checkBoundary } from "./boundary.mjs";
import { verifyEnvelope, dedupCheck, spoolAppend, spoolList, transportInfo } from "./l2.mjs";
import { policyInfo, evaluatePolicy, PolicyInputError } from "./policy.mjs";
import { transportStatus } from "./transport/status.mjs";

const MAX_FRAME = 1024 * 1024;

// Control-channel error table subset. These are control errors, not wire frames;
// the code/num/retryable triple mirrors spec/errors.v0.json.
const ERROR_META = {
  E_PROTO: { num: 1000, retryable: false },
  E_UNSUPPORTED: { num: 1002, retryable: false },
  E_TOO_LARGE: { num: 1003, retryable: false },
  E_POLICY: { num: 3000, retryable: false },
  E_INTERNAL: { num: 5000, retryable: true },
};

function sendError(output, id, code, message) {
  const meta = ERROR_META[code] ?? ERROR_META.E_INTERNAL;
  output.write(
    `${JSON.stringify({
      id: id ?? null,
      ok: false,
      error: { code, num: meta.num, message, retryable: meta.retryable },
    })}\n`
  );
}

function sendOk(output, id, result) {
  output.write(`${JSON.stringify({ id, ok: true, result })}\n`);
}

export function runControl({ input = process.stdin, output = process.stdout } = {}) {
  const rl = readline.createInterface({ input, crlfDelay: Infinity });
  let shuttingDown = false;

  rl.on("line", (line) => {
    if (shuttingDown) return;
    if (line.length > MAX_FRAME) {
      sendError(output, null, "E_TOO_LARGE", "control line exceeds 1 MiB");
      return;
    }
    if (line.trim() === "") return;
    let req;
    try {
      req = JSON.parse(line);
    } catch {
      sendError(output, null, "E_PROTO", "invalid JSON");
      return;
    }
    const id = req && (typeof req.id === "string" || typeof req.id === "number") ? req.id : null;
    if (!req || typeof req !== "object" || Array.isArray(req) || typeof req.op !== "string") {
      sendError(output, id, "E_PROTO", "request must be an object with id and op");
      return;
    }
    switch (req.op) {
      case "manifest":
        sendOk(output, id, getManifest());
        return;
      case "hello":
        sendOk(output, id, {
          protocol: "mf/0",
          impl: "node",
          capabilities: ["policy/1"],
          realm: null,
          time: new Date().toISOString(),
        });
        return;
      case "conformance.info":
        sendOk(output, id, {
          scenarios: [
            "control.manifest",
            "control.hello",
            "control.info",
            "control.unknown-op",
            "control.malformed-json",
            "control.boundary.*",
            "control.shutdown",
          ],
          pending: ["L2-full", "L3-quic-wss", "L4-chaos"],
        });
        return;
      case "boundary.check": {
        const config = req.payload && typeof req.payload === "object" ? req.payload.config : undefined;
        const result = checkBoundary(config);
        if (result.error) {
          sendError(output, id, result.error.code, result.error.message);
        } else {
          sendOk(output, id, result);
        }
        return;
      }
      case "l2.envelope.verify": {
        try {
          const payload = req.payload && typeof req.payload === "object" ? req.payload : {};
          sendOk(output, id, verifyEnvelope(payload.envelope, payload.public_key));
        } catch (err) {
          sendError(output, id, err.code === "E_PROTO" ? "E_PROTO" : "E_INTERNAL", err.message);
        }
        return;
      }
      case "l2.dedup.check": {
        try {
          const payload = req.payload && typeof req.payload === "object" ? req.payload : {};
          sendOk(output, id, dedupCheck(payload.origin_realm, payload.msg_id));
        } catch (err) {
          sendError(output, id, err.code === "E_PROTO" ? "E_PROTO" : "E_INTERNAL", err.message);
        }
        return;
      }
      case "l2.spool.append": {
        try {
          const payload = req.payload && typeof req.payload === "object" ? req.payload : {};
          sendOk(output, id, spoolAppend(payload.item));
        } catch (err) {
          sendError(output, id, err.code === "E_PROTO" ? "E_PROTO" : "E_INTERNAL", err.message);
        }
        return;
      }
      case "l2.spool.list": {
        try {
          sendOk(output, id, spoolList());
        } catch (err) {
          sendError(output, id, err.code === "E_PROTO" ? "E_PROTO" : "E_INTERNAL", err.message);
        }
        return;
      }
      case "l2.transport.info":
        sendOk(output, id, transportInfo());
        return;
      case "l2.policy.info":
        sendOk(output, id, policyInfo());
        return;
      case "l2.policy.evaluate": {
        try {
          const payload = req.payload && typeof req.payload === "object" ? req.payload : {};
          if (!payload.envelope || typeof payload.envelope !== "object") {
            throw new PolicyInputError("E_PROTO", "payload.envelope must be an object");
          }
          sendOk(output, id, evaluatePolicy(payload.envelope, payload.context));
        } catch (err) {
          if (err instanceof PolicyInputError) {
            sendError(output, id, err.code, err.message);
          } else {
            sendError(output, id, "E_INTERNAL", err.message);
          }
        }
        return;
      }
      case "l3.transport.status":
        sendOk(output, id, transportStatus());
        return;
      case "shutdown":
        shuttingDown = true;
        sendOk(output, id, { ok: true });
        rl.close();
        setTimeout(() => process.exit(0), 10);
        return;
      default:
        sendError(output, id, "E_UNSUPPORTED", `unsupported operation: ${req.op}`);
    }
  });

  rl.on("close", () => {
    if (!shuttingDown) {
      // stdin closed without an explicit shutdown: clean exit, no listener.
      process.exitCode = 0;
    }
  });
}
