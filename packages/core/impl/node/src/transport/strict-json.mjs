// Strict JSON parser for the transport slice (protocol §4.2–4.4).
//
// The runtime's JSON.parse keeps the last duplicate object key and accepts
// numbers that overflow to Infinity. Both are non-conforming for signed
// payloads. This parser rejects:
//   - invalid UTF-8 and a UTF-8 BOM;
//   - duplicate object keys at any nesting depth;
//   - nesting deeper than 32;
//   - NaN/Infinity (including literals such as 1e400);
//   - lone surrogate escapes and raw control characters in strings;
//   - trailing non-whitespace data.
//
// It is intentionally small and has no dependencies; it is shared by the frame
// codec, the journal, the trust/certificate parser and the local state files.

export const MAX_JSON_DEPTH = 32;

export class StrictJsonError extends Error {
  constructor(message, path = null) {
    super(path ? `${message} at ${path}` : message);
    this.name = "StrictJsonError";
    this.code = "E_PROTO";
    this.path = path;
  }
}

// One decoder for the whole process: a fresh TextDecoder per journal line made
// a long reopen pay a construction cost per record on top of the parse itself.
let utf8Decoder = null;

function decodeUtf8(input) {
  if (typeof input === "string") return input;
  const buffer = Buffer.isBuffer(input) ? input : Buffer.from(input);
  if (buffer.length >= 3 && buffer[0] === 0xef && buffer[1] === 0xbb && buffer[2] === 0xbf) {
    throw new StrictJsonError("UTF-8 BOM is not allowed");
  }
  try {
    if (utf8Decoder === null) utf8Decoder = new TextDecoder("utf-8", { fatal: true });
    return utf8Decoder.decode(buffer);
  } catch {
    throw new StrictJsonError("input is not valid UTF-8");
  }
}

const HEX = /^[0-9a-fA-F]{4}$/;

class Parser {
  constructor(text, maxDepth, captureTopLevel = null) {
    this.text = text;
    this.length = text.length;
    this.index = 0;
    this.maxDepth = maxDepth;
    this.captureTopLevel = captureTopLevel ? new Set(captureTopLevel) : null;
    this.capturedBytes = this.captureTopLevel ? {} : null;
  }

  error(message) {
    throw new StrictJsonError(`${message} at offset ${this.index}`);
  }

  skipWhitespace() {
    while (this.index < this.length) {
      const code = this.text.charCodeAt(this.index);
      if (code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d) {
        this.index++;
      } else {
        break;
      }
    }
  }

  parse() {
    this.skipWhitespace();
    if (this.index >= this.length) this.error("empty JSON input");
    const value = this.parseValue(0, "$");
    this.skipWhitespace();
    if (this.index !== this.length) this.error("trailing data after JSON value");
    return value;
  }

  parseValue(depth, path) {
    if (this.index >= this.length) this.error("unexpected end of JSON input");
    const code = this.text.charCodeAt(this.index);
    if (code === 0x7b) return this.parseObject(depth + 1, path);
    if (code === 0x5b) return this.parseArray(depth + 1, path);
    if (code === 0x22) return this.parseString();
    if (code === 0x74) return this.parseLiteral("true", true);
    if (code === 0x66) return this.parseLiteral("false", false);
    if (code === 0x6e) return this.parseLiteral("null", null);
    if (code === 0x2d || (code >= 0x30 && code <= 0x39)) return this.parseNumber();
    this.error(`unexpected character ${JSON.stringify(this.text[this.index])}`);
  }

  checkDepth(depth, path) {
    if (depth > this.maxDepth) {
      throw new StrictJsonError(`JSON nesting exceeds ${this.maxDepth}`, path);
    }
  }

  parseLiteral(literal, value) {
    if (this.text.slice(this.index, this.index + literal.length) !== literal) {
      this.error(`invalid literal (expected ${literal})`);
    }
    this.index += literal.length;
    return value;
  }

  parseNumber() {
    // Scan the exact language the previous `^-?(?:0|[1-9][0-9]*)...` regex
    // accepted, but never copy `text.slice(this.index)` (the rest of the
    // document) per number: that copy dominated a long journal reopen.
    const text = this.text;
    const start = this.index;
    let index = start;
    if (text.charCodeAt(index) === 0x2d) index += 1; // -
    const first = text.charCodeAt(index);
    if (first === 0x30) {
      index += 1;
    } else if (first >= 0x31 && first <= 0x39) {
      index += 1;
      while (index < this.length) {
        const code = text.charCodeAt(index);
        if (code < 0x30 || code > 0x39) break;
        index += 1;
      }
    } else {
      this.error("invalid JSON number");
    }
    if (index < this.length && text.charCodeAt(index) === 0x2e) {
      const digit = text.charCodeAt(index + 1);
      if (digit >= 0x30 && digit <= 0x39) {
        index += 2;
        while (index < this.length) {
          const code = text.charCodeAt(index);
          if (code < 0x30 || code > 0x39) break;
          index += 1;
        }
      }
    }
    if (index < this.length) {
      const marker = text.charCodeAt(index);
      if (marker === 0x65 || marker === 0x45) {
        let cursor = index + 1;
        const sign = text.charCodeAt(cursor);
        if (sign === 0x2b || sign === 0x2d) cursor += 1;
        const digit = text.charCodeAt(cursor);
        if (digit >= 0x30 && digit <= 0x39) {
          index = cursor + 1;
          while (index < this.length) {
            const code = text.charCodeAt(index);
            if (code < 0x30 || code > 0x39) break;
            index += 1;
          }
        }
      }
    }
    const raw = text.slice(start, index);
    const value = Number(raw);
    if (!Number.isFinite(value)) this.error(`non-finite JSON number ${raw}`);
    this.index = index;
    return value;
  }

  parseString() {
    // Caller has verified the opening quote. Unescaped strings are returned as
    // one slice; the old implementation concatenated one character at a time,
    // which allocated thousands of intermediate strings per journal record.
    this.index++;
    let segmentStart = this.index;
    let out = "";
    let escaped = false;
    while (this.index < this.length) {
      const code = this.text.charCodeAt(this.index);
      if (code === 0x22) {
        const end = this.index++;
        const value = escaped ? out + this.text.slice(segmentStart, end) : this.text.slice(segmentStart, end);
        // A slice keeps the whole document string alive. Short values (ids,
        // realms, keys, timestamps) are the ones long-lived indexes retain, so
        // detach them; large values (bodies, certificates) stay zero-copy slices.
        if (value.length <= 128) return Buffer.from(value, "utf8").toString("utf8");
        return value;
      }
      if (code < 0x20) this.error("unescaped control character in string");
      if (code !== 0x5c) {
        this.index++;
        continue;
      }
      if (!escaped) escaped = true;
      out += this.text.slice(segmentStart, this.index);
      this.index++;
      if (this.index >= this.length) this.error("unterminated string escape");
      const escape = this.text[this.index++];
      switch (escape) {
        case '"':
          out += '"';
          break;
        case "\\":
          out += "\\";
          break;
        case "/":
          out += "/";
          break;
        case "b":
          out += "\b";
          break;
        case "f":
          out += "\f";
          break;
        case "n":
          out += "\n";
          break;
        case "r":
          out += "\r";
          break;
        case "t":
          out += "\t";
          break;
        case "u": {
          const digits = this.text.slice(this.index, this.index + 4);
          if (!HEX.test(digits)) this.error("invalid \\u escape");
          const unit = parseInt(digits, 16);
          this.index += 4;
          if (unit >= 0xd800 && unit <= 0xdbff) {
            if (this.text.slice(this.index, this.index + 2) !== "\\u") {
              this.error("lone high surrogate");
            }
            const lowDigits = this.text.slice(this.index + 2, this.index + 6);
            if (!HEX.test(lowDigits)) this.error("invalid low surrogate escape");
            const low = parseInt(lowDigits, 16);
            if (low < 0xdc00 || low > 0xdfff) this.error("lone high surrogate");
            this.index += 6;
            out += String.fromCharCode(unit, low);
          } else if (unit >= 0xdc00 && unit <= 0xdfff) {
            this.error("lone low surrogate");
          } else {
            out += String.fromCharCode(unit);
          }
          break;
        }
        default:
          this.error(`invalid string escape \\${escape}`);
      }
      segmentStart = this.index;
    }
    this.error("unterminated string");
  }

  parseObject(depth, path) {
    this.checkDepth(depth, path);
    this.index++; // {
    const object = {};
    const keys = new Set();
    this.skipWhitespace();
    if (this.text[this.index] === "}") {
      this.index++;
      return object;
    }
    for (;;) {
      this.skipWhitespace();
      if (this.text[this.index] !== '"') this.error("object key must be a string");
      const key = this.parseString();
      if (keys.has(key)) throw new StrictJsonError(`duplicate object key ${JSON.stringify(key)}`, path);
      keys.add(key);
      this.skipWhitespace();
      if (this.text[this.index] !== ":") this.error("expected ':' after object key");
      this.index++;
      this.skipWhitespace();
      const capture =
        this.captureTopLevel !== null && depth === 1 && this.captureTopLevel.has(key);
      const start = this.index;
      const value = this.parseValue(depth, `${path}.${key}`);
      if (capture) {
        this.capturedBytes[key] = Buffer.byteLength(this.text.slice(start, this.index), "utf8");
      }
      Object.defineProperty(object, key, {
        value,
        enumerable: true,
        configurable: true,
        writable: true,
      });
      this.skipWhitespace();
      const separator = this.text[this.index];
      if (separator === ",") {
        this.index++;
        this.skipWhitespace();
        if (this.text[this.index] === "}") this.error("trailing comma in object");
        continue;
      }
      if (separator === "}") {
        this.index++;
        return object;
      }
      this.error("expected ',' or '}' in object");
    }
  }

  parseArray(depth, path) {
    this.checkDepth(depth, path);
    this.index++; // [
    const array = [];
    this.skipWhitespace();
    if (this.text[this.index] === "]") {
      this.index++;
      return array;
    }
    for (;;) {
      this.skipWhitespace();
      array.push(this.parseValue(depth, `${path}[${array.length}]`));
      this.skipWhitespace();
      const separator = this.text[this.index];
      if (separator === ",") {
        this.index++;
        this.skipWhitespace();
        if (this.text[this.index] === "]") this.error("trailing comma in array");
        continue;
      }
      if (separator === "]") {
        this.index++;
        return array;
      }
      this.error("expected ',' or ']' in array");
    }
  }
}

export function parseStrictJson(input, { requireObject = false, maxDepth = MAX_JSON_DEPTH } = {}) {
  const text = decodeUtf8(input);
  const value = new Parser(text, maxDepth).parse();
  if (requireObject && (!value || typeof value !== "object" || Array.isArray(value))) {
    throw new StrictJsonError("JSON value must be an object");
  }
  return value;
}

// Same parser, plus the transmitted UTF-8 byte length of selected top-level
// members. The frame codec uses this to measure the `envelope` member exactly
// as received, before admission, without a second serialization.
export function parseStrictJsonWithMetadata(
  input,
  { requireObject = false, maxDepth = MAX_JSON_DEPTH, captureTopLevel = [] } = {}
) {
  const text = decodeUtf8(input);
  const parser = new Parser(text, maxDepth, captureTopLevel);
  const value = parser.parse();
  if (requireObject && (!value || typeof value !== "object" || Array.isArray(value))) {
    throw new StrictJsonError("JSON value must be an object");
  }
  return { value, capturedBytes: parser.capturedBytes ?? {} };
}

export function isStrictJsonError(err) {
  return err instanceof StrictJsonError;
}
