// RFC 8785 JCS canonicalizer for the L2 signed field set.
// This is an implementation copy of conformance/lib/canonical-json.mjs; keep the two in
// sync. The broker does not import the conformance tree (the implementation must stand alone).
// Scope: finite numbers, valid Unicode, no duplicate keys, no cycles, max depth 32.

const MAX_DEPTH = 32;

export class CanonicalJsonError extends Error {
  constructor(message) {
    super(message);
    this.name = "CanonicalJsonError";
  }
}

function hasLoneSurrogate(s) {
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = s.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) return true;
      i++;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

function encodeString(s) {
  if (hasLoneSurrogate(s)) throw new CanonicalJsonError("lone surrogate in string");
  return JSON.stringify(s);
}

function encodeNumber(n) {
  if (!Number.isFinite(n)) throw new CanonicalJsonError("non-finite number");
  return JSON.stringify(n);
}

function encode(value, depth, stack) {
  if (depth > MAX_DEPTH) throw new CanonicalJsonError("max depth exceeded");
  if (value === null) return "null";
  const type = typeof value;
  if (type === "boolean") return value ? "true" : "false";
  if (type === "string") return encodeString(value);
  if (type === "number") return encodeNumber(value);
  if (type === "bigint") throw new CanonicalJsonError("bigint is not JSON");
  if (type !== "object") throw new CanonicalJsonError(`unsupported JSON type: ${type}`);
  if (stack.includes(value)) throw new CanonicalJsonError("cycle detected");
  stack.push(value);
  try {
    if (Array.isArray(value)) {
      const parts = [];
      for (let i = 0; i < value.length; i++) {
        if (!Object.prototype.hasOwnProperty.call(value, i)) {
          throw new CanonicalJsonError("sparse array is not JSON");
        }
        parts.push(encode(value[i], depth + 1, stack));
      }
      return `[${parts.join(",")}]`;
    }
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) {
      throw new CanonicalJsonError("non-plain object is not JSON");
    }
    const keys = Object.keys(value);
    for (const key of keys) {
      if (hasLoneSurrogate(key)) throw new CanonicalJsonError("lone surrogate in key");
      if (value[key] === undefined) throw new CanonicalJsonError(`undefined at ${JSON.stringify(key)}`);
    }
    keys.sort();
    return `{${keys.map((k) => `${encodeString(k)}:${encode(value[k], depth + 1, stack)}`).join(",")}}`;
  } finally {
    stack.pop();
  }
}

export function canonicalize(value) {
  return encode(value, 0, []);
}

export function canonicalizeBytes(value) {
  return Buffer.from(canonicalize(value), "utf8");
}
