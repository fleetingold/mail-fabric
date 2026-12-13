// Transport frame codec, per frozen protocol §4.1:
//   4-byte big-endian length + UTF-8 JSON object; 0 < len <= 1 MiB.
// This module is part of the P2 transport profile (docs/transport-v0.md), not a
// change to the frozen wire spec. It performs no I/O and holds no state.
//
// The body is parsed with the strict parser (protocol §4.2–4.4): duplicate
// object keys, depth > 32, invalid UTF-8 and non-finite numbers are E_PROTO.

import { parseStrictJsonWithMetadata } from "./strict-json.mjs";

export const MAX_FRAME_BYTES = 1024 * 1024;

export class FrameError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "FrameError";
    this.code = code;
  }
}

function proto(message) {
  return new FrameError("E_PROTO", message);
}

function tooLarge(message) {
  return new FrameError("E_TOO_LARGE", message);
}

export function encodeFrame(value) {
  let json;
  try {
    json = Buffer.from(JSON.stringify(value), "utf8");
  } catch (err) {
    throw proto(`value is not JSON-serializable: ${err.message}`);
  }
  if (json.length === 0) throw proto("frame payload is empty");
  if (json.length > MAX_FRAME_BYTES) {
    throw tooLarge(`frame payload is ${json.length} bytes, limit ${MAX_FRAME_BYTES}`);
  }
  const header = Buffer.allocUnsafe(4);
  header.writeUInt32BE(json.length, 0);
  return Buffer.concat([header, json]);
}

// Incremental decoder. `onFrame` receives one parsed JSON object per call plus
// `{raw, capturedBytes}`: the raw frame body and the transmitted byte length of
// the top-level `envelope` member when present. `onError` receives a FrameError
// and the decoder refuses further input. The caller is responsible for closing
// the connection after onError.
export class FrameDecoder {
  constructor(onFrame, onError) {
    this.onFrame = onFrame;
    this.onError = onError;
    this.buffer = Buffer.alloc(0);
    this.failed = false;
  }

  push(chunk) {
    if (this.failed) return;
    this.buffer = this.buffer.length === 0 ? chunk : Buffer.concat([this.buffer, chunk]);
    while (!this.failed && this.buffer.length >= 4) {
      const length = this.buffer.readUInt32BE(0);
      if (length === 0) {
        this.fail(proto("frame length 0 is invalid"));
        return;
      }
      if (length > MAX_FRAME_BYTES) {
        this.fail(tooLarge(`frame length ${length} exceeds ${MAX_FRAME_BYTES}`));
        return;
      }
      if (this.buffer.length < 4 + length) return;
      const body = this.buffer.subarray(4, 4 + length);
      this.buffer = this.buffer.subarray(4 + length);
      let parsed;
      try {
        parsed = parseStrictJsonWithMetadata(body, {
          requireObject: true,
          captureTopLevel: ["envelope"],
        });
      } catch (err) {
        this.fail(proto(`frame body is not strict JSON: ${err.message}`));
        return;
      }
      this.onFrame(parsed.value, { raw: body, capturedBytes: parsed.capturedBytes });
    }
  }

  fail(err) {
    if (this.failed) return;
    this.failed = true;
    this.buffer = Buffer.alloc(0);
    this.onError(err);
  }
}
