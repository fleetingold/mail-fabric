// RFC 8785 JSON Canonicalization Scheme (JCS) for the mf/0 signed field set.
// Scope: JSON values representable by JSON.parse/JSON.stringify, finite numbers,
// valid Unicode strings, no duplicate keys (the caller must reject duplicates
// before constructing the value), no cycles.

const MAX_DEPTH_DEFAULT = 32;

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
  if (hasLoneSurrogate(s)) {
    throw new CanonicalJsonError("lone surrogate in string");
  }
  // JSON.stringify produces the shortest valid JSON escaping for UTF-16 strings
  // (short escapes for \b \t \n \f \r, \u00xx for other controls, literal
  // non-ASCII). This matches RFC 8785 string serialization for valid Unicode.
  return JSON.stringify(s);
}

function encodeNumber(n) {
  if (!Number.isFinite(n)) {
    throw new CanonicalJsonError("non-finite number");
  }
  // RFC 8785 uses the ECMAScript Number::toString shortest round-trip form.
  // JSON.stringify delegates to the same formatting for finite numbers and
  // serializes -0 as "0".
  return JSON.stringify(n);
}

function encode(value, depth, stack, maxDepth) {
  if (depth > maxDepth) {
    throw new CanonicalJsonError("max depth exceeded");
  }
  if (value === null) return "null";
  const type = typeof value;
  if (type === "boolean") return value ? "true" : "false";
  if (type === "string") return encodeString(value);
  if (type === "number") return encodeNumber(value);
  if (type === "bigint") throw new CanonicalJsonError("bigint is not JSON");
  if (type !== "object") {
    throw new CanonicalJsonError(`unsupported JSON value type: ${type}`);
  }
  if (stack.includes(value)) {
    throw new CanonicalJsonError("cycle detected");
  }
  stack.push(value);
  try {
    if (Array.isArray(value)) {
      const parts = [];
      for (let i = 0; i < value.length; i++) {
        if (!Object.prototype.hasOwnProperty.call(value, i)) {
          throw new CanonicalJsonError("sparse array is not JSON");
        }
        parts.push(encode(value[i], depth + 1, stack, maxDepth));
      }
      return `[${parts.join(",")}]`;
    }
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) {
      throw new CanonicalJsonError("non-plain object is not JSON");
    }
    const keys = Object.keys(value);
    for (const key of keys) {
      if (hasLoneSurrogate(key)) {
        throw new CanonicalJsonError("lone surrogate in object key");
      }
      if (value[key] === undefined) {
        throw new CanonicalJsonError(`undefined value at key ${JSON.stringify(key)}`);
      }
    }
    // Array.prototype.sort on strings compares UTF-16 code units, which is the
    // ordering required by RFC 8785 section 3.2.3.
    keys.sort();
    const body = keys
      .map((key) => `${encodeString(key)}:${encode(value[key], depth + 1, stack, maxDepth)}`)
      .join(",");
    return `{${body}}`;
  } finally {
    stack.pop();
  }
}

export function canonicalize(value, options = {}) {
  const maxDepth = options.maxDepth ?? MAX_DEPTH_DEFAULT;
  return encode(value, 0, [], maxDepth);
}

export function canonicalizeBytes(value, options = {}) {
  return Buffer.from(canonicalize(value, options), "utf8");
}
