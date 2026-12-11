// Small JSON Schema (2020-12 subset) validator used by the P1 conformance
// harness. It is intentionally dependency-free and covers the keywords used in
// spec/schemas/*.json. It is not a general-purpose validator and must not be
// used as a security boundary.

import fs from "node:fs";
import path from "node:path";

const MAX_DEPTH = 128;

function decodePointerSegment(seg) {
  return decodeURIComponent(seg).replace(/~1/g, "/").replace(/~0/g, "~");
}

function resolvePointer(doc, pointer) {
  if (pointer === "" || pointer === "#") return doc;
  let p = pointer;
  if (p.startsWith("#")) p = p.slice(1);
  if (!p.startsWith("/")) throw new Error(`unsupported $ref fragment: ${pointer}`);
  let cur = doc;
  for (const raw of p.slice(1).split("/")) {
    const key = decodePointerSegment(raw);
    if (cur === null || typeof cur !== "object" || !(key in cur)) {
      throw new Error(`unresolved $ref pointer: ${pointer}`);
    }
    cur = cur[key];
  }
  return cur;
}

function typeOf(value) {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  return typeof value;
}

function matchesType(value, type) {
  switch (type) {
    case "null":
      return value === null;
    case "boolean":
      return typeof value === "boolean";
    case "object":
      return value !== null && typeof value === "object" && !Array.isArray(value);
    case "array":
      return Array.isArray(value);
    case "number":
      return typeof value === "number" && Number.isFinite(value);
    case "integer":
      return typeof value === "number" && Number.isInteger(value);
    case "string":
      return typeof value === "string";
    default:
      return false;
  }
}

function deepEqual(a, b) {
  if (a === b) return true;
  if (typeof a !== typeof b) return false;
  if (a === null || b === null) return false;
  if (typeof a !== "object") return false;
  if (Array.isArray(a) !== Array.isArray(b)) return false;
  if (Array.isArray(a)) {
    if (a.length !== b.length) return false;
    return a.every((v, i) => deepEqual(v, b[i]));
  }
  const ak = Object.keys(a);
  const bk = Object.keys(b);
  if (ak.length !== bk.length) return false;
  for (const k of ak) {
    if (!Object.prototype.hasOwnProperty.call(b, k)) return false;
    if (!deepEqual(a[k], b[k])) return false;
  }
  return true;
}

function codePointLength(s) {
  return [...s].length;
}

const TIMESTAMP_RE =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})\.(\d{3})Z$/;

function isMfTimestamp(s) {
  const m = TIMESTAMP_RE.exec(s);
  if (!m) return false;
  const [, y, mo, d, h, mi, se] = m.map((x, i) => (i === 0 ? x : Number(x)));
  if (mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || se > 59) {
    return false;
  }
  const dt = new Date(Date.UTC(2000, mo - 1, d, h, mi, se));
  dt.setUTCFullYear(y);
  return (
    dt.getUTCFullYear() === y &&
    dt.getUTCMonth() === mo - 1 &&
    dt.getUTCDate() === d
  );
}

export class SchemaValidator {
  constructor(schemaDir) {
    this.schemaDir = schemaDir;
    this.cache = new Map();
  }

  load(name) {
    const file = path.isAbsolute(name) ? name : path.join(this.schemaDir, name);
    const resolved = path.resolve(file);
    if (this.cache.has(resolved)) return this.cache.get(resolved);
    if (!fs.existsSync(resolved)) {
      throw new Error(`schema file not found: ${resolved}`);
    }
    const doc = JSON.parse(fs.readFileSync(resolved, "utf8"));
    this.cache.set(resolved, doc);
    return doc;
  }

  validate(schemaOrName, data) {
    const schema =
      typeof schemaOrName === "string" ? this.load(schemaOrName) : schemaOrName;
    const errors = [];
    this.#validateNode(schema, schema, data, "", errors, 0);
    return { valid: errors.length === 0, errors };
  }

  #resolveRef(ref, root) {
    const hash = ref.indexOf("#");
    const file = hash === -1 ? ref : ref.slice(0, hash);
    const pointer = hash === -1 ? "" : ref.slice(hash + 1);
    if (file) {
      const doc = this.load(file);
      return { node: pointer ? resolvePointer(doc, pointer) : doc, root: doc };
    }
    return { node: pointer ? resolvePointer(root, pointer) : root, root };
  }

  #validateNode(node, root, data, pointer, errors, depth) {
    if (depth > MAX_DEPTH) {
      errors.push({ path: pointer, keyword: "$ref", message: "validation depth exceeded" });
      return;
    }
    if (node === true || node === undefined) return;
    if (node === false) {
      errors.push({ path: pointer, keyword: "false", message: "schema is false" });
      return;
    }
    if (typeof node !== "object") {
      errors.push({ path: pointer, keyword: "schema", message: "schema node is not an object" });
      return;
    }
    if (node.$ref) {
      const { node: target, root: targetRoot } = this.#resolveRef(node.$ref, root);
      this.#validateNode(target, targetRoot, data, pointer, errors, depth + 1);
      return;
    }

    if (Array.isArray(node.allOf)) {
      for (const sub of node.allOf) {
        this.#validateNode(sub, root, data, pointer, errors, depth + 1);
      }
    }

    if (node.type !== undefined) {
      const types = Array.isArray(node.type) ? node.type : [node.type];
      if (!types.some((t) => matchesType(data, t))) {
        errors.push({
          path: pointer,
          keyword: "type",
          message: `expected ${types.join("|")}, got ${typeOf(data)}`,
        });
        return;
      }
    }

    if (Object.prototype.hasOwnProperty.call(node, "const") && !deepEqual(data, node.const)) {
      errors.push({ path: pointer, keyword: "const", message: `expected ${JSON.stringify(node.const)}` });
      return;
    }

    if (Array.isArray(node.enum) && !node.enum.some((v) => deepEqual(data, v))) {
      errors.push({ path: pointer, keyword: "enum", message: "value is not in enum" });
      return;
    }

    if (typeof data === "string") {
      if (typeof node.pattern === "string" && !new RegExp(node.pattern, "u").test(data)) {
        errors.push({
          path: pointer,
          keyword: "pattern",
          message: `does not match ${node.pattern}`,
        });
      }
      const len = codePointLength(data);
      if (typeof node.minLength === "number" && len < node.minLength) {
        errors.push({ path: pointer, keyword: "minLength", message: `length ${len} < ${node.minLength}` });
      }
      if (typeof node.maxLength === "number" && len > node.maxLength) {
        errors.push({ path: pointer, keyword: "maxLength", message: `length ${len} > ${node.maxLength}` });
      }
      if (node.format === "mf-timestamp" && !isMfTimestamp(data)) {
        errors.push({ path: pointer, keyword: "format", message: "expected UTC timestamp with milliseconds" });
      }
      if (node.format === "date-time" && !isMfTimestamp(data)) {
        errors.push({ path: pointer, keyword: "format", message: "expected RFC3339 timestamp" });
      }
    }

    if (typeof data === "number") {
      if (typeof node.minimum === "number" && data < node.minimum) {
        errors.push({ path: pointer, keyword: "minimum", message: `${data} < ${node.minimum}` });
      }
      if (typeof node.maximum === "number" && data > node.maximum) {
        errors.push({ path: pointer, keyword: "maximum", message: `${data} > ${node.maximum}` });
      }
    }

    if (Array.isArray(data)) {
      if (typeof node.minItems === "number" && data.length < node.minItems) {
        errors.push({ path: pointer, keyword: "minItems", message: `items ${data.length} < ${node.minItems}` });
      }
      if (typeof node.maxItems === "number" && data.length > node.maxItems) {
        errors.push({ path: pointer, keyword: "maxItems", message: `items ${data.length} > ${node.maxItems}` });
      }
      if (node.uniqueItems === true) {
        for (let i = 0; i < data.length; i++) {
          for (let j = i + 1; j < data.length; j++) {
            if (deepEqual(data[i], data[j])) {
              errors.push({ path: pointer, keyword: "uniqueItems", message: `items ${i} and ${j} are equal` });
            }
          }
        }
      }
      const itemsSchema = node.items;
      if (itemsSchema && !Array.isArray(itemsSchema)) {
        data.forEach((item, i) => {
          this.#validateNode(itemsSchema, root, item, `${pointer}/${i}`, errors, depth + 1);
        });
      }
    }

    if (data !== null && typeof data === "object" && !Array.isArray(data)) {
      const keys = Object.keys(data);
      if (typeof node.minProperties === "number" && keys.length < node.minProperties) {
        errors.push({ path: pointer, keyword: "minProperties", message: `properties ${keys.length} < ${node.minProperties}` });
      }
      if (typeof node.maxProperties === "number" && keys.length > node.maxProperties) {
        errors.push({ path: pointer, keyword: "maxProperties", message: `properties ${keys.length} > ${node.maxProperties}` });
      }
      if (Array.isArray(node.required)) {
        for (const key of node.required) {
          if (!Object.prototype.hasOwnProperty.call(data, key)) {
            const childPointer = `${pointer}/${key.replace(/~/g, "~0").replace(/\//g, "~1")}`;
            errors.push({ path: childPointer, keyword: "required", message: `missing required property ${key}` });
          }
        }
      }
      const props = node.properties ?? {};
      const patterns = Object.entries(node.patternProperties ?? {});
      for (const [key, value] of Object.entries(data)) {
        const childPointer = `${pointer}/${key.replace(/~/g, "~0").replace(/\//g, "~1")}`;
        let matched = false;
        if (Object.prototype.hasOwnProperty.call(props, key)) {
          matched = true;
          this.#validateNode(props[key], root, value, childPointer, errors, depth + 1);
        }
        for (const [pattern, sub] of patterns) {
          if (new RegExp(pattern, "u").test(key)) {
            matched = true;
            this.#validateNode(sub, root, value, childPointer, errors, depth + 1);
          }
        }
        if (!matched && node.additionalProperties === false) {
          errors.push({ path: childPointer, keyword: "additionalProperties", message: `unexpected property ${key}` });
        } else if (!matched && node.additionalProperties && typeof node.additionalProperties === "object") {
          this.#validateNode(node.additionalProperties, root, value, childPointer, errors, depth + 1);
        }
      }
    }

    if (Array.isArray(node.anyOf)) {
      const ok = node.anyOf.some((sub) => {
        const tmp = [];
        this.#validateNode(sub, root, data, pointer, tmp, depth + 1);
        return tmp.length === 0;
      });
      if (!ok) {
        errors.push({ path: pointer, keyword: "anyOf", message: "no anyOf branch matched" });
      }
    }

    if (Array.isArray(node.oneOf)) {
      let matched = 0;
      for (const sub of node.oneOf) {
        const tmp = [];
        this.#validateNode(sub, root, data, pointer, tmp, depth + 1);
        if (tmp.length === 0) matched++;
      }
      if (matched !== 1) {
        errors.push({ path: pointer, keyword: "oneOf", message: `expected exactly one branch, matched ${matched}` });
      }
    }

    if (node.not !== undefined) {
      const tmp = [];
      this.#validateNode(node.not, root, data, pointer, tmp, depth + 1);
      if (tmp.length === 0) {
        errors.push({ path: pointer, keyword: "not", message: "value must not match the not-schema" });
      }
    }
  }
}

export function validateWithFile(schemaDir, schemaFile, data) {
  return new SchemaValidator(schemaDir).validate(schemaFile, data);
}
