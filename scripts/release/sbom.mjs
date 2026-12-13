#!/usr/bin/env node
// Generate an SPDX 2.3 JSON SBOM for the repository release unit.
//
// Sources:
//   package-lock.json                      (npm workspace + dependencies)
//   packages/core/impl/go/go.sum           (Go module inventory)
//   packages/core/impl/rust/Cargo.lock     (Rust crates + dependency graph)
//
// Scope and limits (documented in docs/release-engineering-20261213.md):
//   * licenses are NOASSERTION — this is an inventory, not a legal review;
//   * npm and Go relationships are a flat root -> component inventory;
//   * Rust relationships follow Cargo.lock dependencies;
//   * Go checksums are recorded as comments because go.sum h1 hashes are
//     module dirhashes, not file checksums.
//
// The output is deterministic for a fixed version/commit/source tree; the
// creation time defaults to the commit timestamp, not wall-clock time.
//
// Usage:
//   node scripts/release/sbom.mjs [--out dist/sbom.spdx.json] [--version X]
//                                 [--commit <sha>] [--created <iso>]
//
// Exit codes: 0 = written and valid, 2 = input/validation error.

import fs from "node:fs";
import path from "node:path";
import {
  REPO_ROOT,
  git,
  parseArgs,
  purlName,
  readJson,
  readText,
  repoRelative,
  spdxId,
  writeText,
} from "./lib.mjs";

const SPDX_VERSION = "SPDX-2.3";

function npmPurl(name, version) {
  return `pkg:npm/${purlName(name)}@${version}`;
}

function goPurl(name, version) {
  return `pkg:golang/${name}@${version}`;
}

function cargoPurl(name, version) {
  return `pkg:cargo/${name}@${version}`;
}

function hexFromIntegrity(integrity) {
  if (typeof integrity !== "string") return null;
  const entries = integrity.split(/\s+/).filter(Boolean);
  for (const algorithm of ["sha512", "sha256", "sha1"]) {
    const entry = entries.find((value) => value.startsWith(`${algorithm}-`));
    if (entry === undefined) continue;
    const base64 = entry.slice(algorithm.length + 1);
    return { algorithm: algorithm.toUpperCase(), checksumValue: Buffer.from(base64, "base64").toString("hex") };
  }
  return null;
}

function npmComponents(lock) {
  const components = [];
  for (const [key, entry] of Object.entries(lock.packages ?? {})) {
    if (key === "" || entry === null || entry.link === true) continue;
    const name =
      entry.name ??
      (key.includes("node_modules/")
        ? key.slice(key.lastIndexOf("node_modules/") + "node_modules/".length)
        : null);
    if (!name || !entry.version) continue;
    components.push({
      ecosystem: "npm",
      name,
      version: entry.version,
      purl: npmPurl(name, versionOf(entry)),
      checksum: hexFromIntegrity(entry.integrity),
      comment: `package-lock.json ${key}`,
    });
  }
  return components;
}

function versionOf(entry) {
  return entry.version;
}

function goComponents(root) {
  const goDir = path.join(root, "packages/core/impl/go");
  const gomod = readText(path.join(goDir, "go.mod"));
  const gosum = readText(path.join(goDir, "go.sum"));

  const direct = new Set();
  const requireBlock = gomod.match(/require \(([\s\S]*?)\)/);
  const requireLines = requireBlock ? requireBlock[1].split(/\r?\n/) : [];
  for (const line of gomod.split(/\r?\n/)) {
    const single = /^require\s+(\S+)\s+v\S+/.exec(line);
    if (single) direct.add(single[1]);
  }
  for (const line of requireLines) {
    const match = /^\s*(\S+)\s+v\S+/.exec(line);
    if (match) direct.add(match[1]);
  }

  const seen = new Map();
  for (const line of gosum.split(/\r?\n/)) {
    if (!line.trim() || line.startsWith("#")) continue;
    const match = /^(\S+)\s+(\S+)\s+h1:(\S+)$/.exec(line);
    if (match === null) continue;
    const [, name, version, hash] = match;
    if (version.endsWith("/go.mod")) continue;
    const key = `${name}@${version}`;
    if (seen.has(key)) continue;
    seen.set(key, {
      ecosystem: "golang",
      name,
      version,
      purl: goPurl(name, version),
      checksum: null,
      comment: `go.sum h1:${hash}; ${direct.has(name) ? "direct" : "indirect"} requirement`,
    });
  }
  return [...seen.values()];
}

function parseCargoLock(text) {
  const blocks = text.split(/\n\[\[package\]\]\n/).slice(1);
  const packages = [];
  for (const block of blocks) {
    const name = /^name = "(.+)"$/m.exec(block)?.[1];
    const version = /^version = "(.+)"$/m.exec(block)?.[1];
    if (name === undefined || version === undefined) continue;
    const source = /^source = "(.+)"$/m.exec(block)?.[1] ?? null;
    const checksum = /^checksum = "(.+)"$/m.exec(block)?.[1] ?? null;
    const depBlock = /^dependencies = \[([\s\S]*?)^\]/m.exec(block)?.[1] ?? "";
    const dependencies = [...depBlock.matchAll(/"([^"]+)"/g)].map((match) => match[1]);
    packages.push({ name, version, source, checksum, dependencies });
  }
  return packages;
}

function rustComponents(root) {
  const lockPath = path.join(root, "packages/core/impl/rust/Cargo.lock");
  const packages = parseCargoLock(readText(lockPath));
  const registry = packages.filter(
    (pkg) => pkg.source !== null && pkg.source.includes("registry+")
  );
  const local = packages.find((pkg) => pkg.name === "mf-broker") ?? null;
  return { registry, local, all: packages };
}

function makePackage({ name, version, purl, checksum, comment, kind }) {
  const pkg = {
    SPDXID: spdxId(kind, name, version),
    name,
    versionInfo: version,
    downloadLocation: "NOASSERTION",
    filesAnalyzed: false,
    licenseConcluded: "NOASSERTION",
    licenseDeclared: "NOASSERTION",
    copyrightText: "NOASSERTION",
    externalRefs: [
      {
        referenceCategory: "PACKAGE-MANAGER",
        referenceType: "purl",
        referenceLocator: purl,
      },
    ],
    comment,
  };
  if (checksum !== null) {
    pkg.checksums = [
      { algorithm: checksum.algorithm, checksumValue: checksum.checksumValue },
    ];
  }
  return pkg;
}

function main(argv) {
  const opts = parseArgs(argv, {
    defaults: { out: path.join(REPO_ROOT, "dist/sbom.spdx.json"), version: null, commit: null, created: null, help: false },
    values: { "--out": "out", "--version": "version", "--commit": "commit", "--created": "created" },
  });
  if (opts.help) {
    console.log(
      "Usage: node scripts/release/sbom.mjs [--out <file>] [--version <X>] [--commit <sha>] [--created <iso>]"
    );
    return 0;
  }

  const rootJson = readJson(path.join(REPO_ROOT, "package.json"));
  const version = opts.version ?? rootJson.version;
  const commit = opts.commit ?? git(["rev-parse", "HEAD"]);
  const created =
    opts.created ??
    new Date(Number(git(["log", "-1", "--format=%ct"])) * 1000)
      .toISOString()
      .replace(/\.\d{3}Z$/, "Z");

  const rootPackage = makePackage({
    kind: "root",
    name: "mail-fabric",
    version,
    purl: `pkg:npm/mail-fabric@${version}`,
    checksum: null,
    comment:
      "Repository release unit (private npm package); includes the frozen mf/1.0.0 protocol and Node/Go/Rust implementations.",
  });
  // Keep the root id readable and stable across releases.
  rootPackage.SPDXID = "SPDXRef-Package-mail-fabric";

  const npm = npmComponents(readJson(path.join(REPO_ROOT, "package-lock.json")));
  const go = goComponents(REPO_ROOT);
  const rust = rustComponents(REPO_ROOT);

  const packages = [rootPackage];
  const relationships = [];
  const addRelationship = (from, type, to) => {
    const key = `${from}\0${type}\0${to}`;
    if (!relationships.some((rel) => `${rel.spdxElementId}\0${rel.relationshipType}\0${rel.relatedSpdxElement}` === key)) {
      relationships.push({
        spdxElementId: from,
        relationshipType: type,
        relatedSpdxElement: to,
      });
    }
  };

  for (const component of npm) {
    const pkg = makePackage({ kind: "npm", ...component });
    packages.push(pkg);
    addRelationship(rootPackage.SPDXID, "DEPENDS_ON", pkg.SPDXID);
  }
  for (const component of go) {
    const pkg = makePackage({ kind: "golang", ...component });
    packages.push(pkg);
    addRelationship(rootPackage.SPDXID, "DEPENDS_ON", pkg.SPDXID);
  }

  // Rust: include the local binary crate and every registry crate; rebuild the
  // Cargo.lock dependency graph with exact name+version edges where possible.
  const rustPackages = new Map();
  for (const component of rust.all) {
    if (component.source !== null && !component.source.includes("registry+")) continue;
    const checksum = component.checksum
      ? { algorithm: "SHA256", checksumValue: component.checksum }
      : null;
    const pkg = makePackage({
      kind: "cargo",
      name: component.name,
      version: component.version,
      purl: cargoPurl(component.name, component.version),
      checksum,
      comment:
        component.source === null
          ? "local Cargo package (path)"
          : `Cargo.lock registry ${component.source}`,
    });
    rustPackages.set(`${component.name}@${component.version}`, pkg);
    packages.push(pkg);
  }
  const mfBrokerKey = rust.local ? `mf-broker@${rust.local.version}` : null;
  const mfBroker = mfBrokerKey ? rustPackages.get(mfBrokerKey) : null;
  if (mfBroker !== null) {
    addRelationship(rootPackage.SPDXID, "DEPENDS_ON", mfBroker.SPDXID);
  }
  for (const component of rust.all) {
    if (component.source !== null && !component.source.includes("registry+")) continue;
    const from = rustPackages.get(`${component.name}@${component.version}`);
    if (from === undefined) continue;
    for (const dependency of component.dependencies) {
      const matches = dependency.includes(" ")
        ? [dependency]
        : rust.all
            .filter((candidate) => candidate.name === dependency)
            .map((candidate) => `${candidate.name} ${candidate.version}`);
      for (const match of matches) {
        const [depName, depVersion] = match.split(/\s+/);
        const target = rustPackages.get(`${depName}@${depVersion}`);
        if (target !== undefined) {
          addRelationship(from.SPDXID, "DEPENDS_ON", target.SPDXID);
        }
      }
    }
  }

  packages.sort((a, b) => a.SPDXID.localeCompare(b.SPDXID));
  relationships.sort(
    (a, b) =>
      a.spdxElementId.localeCompare(b.spdxElementId) ||
      a.relationshipType.localeCompare(b.relationshipType) ||
      a.relatedSpdxElement.localeCompare(b.relatedSpdxElement)
  );

  const ids = new Set(packages.map((pkg) => pkg.SPDXID));
  for (const relationship of relationships) {
    if (!ids.has(relationship.spdxElementId) || !ids.has(relationship.relatedSpdxElement)) {
      throw new Error(
        `relationship references unknown SPDX id: ${relationship.spdxElementId} -> ${relationship.relatedSpdxElement}`
      );
    }
  }
  if (ids.size !== packages.length) {
    throw new Error("duplicate SPDX ids generated");
  }

  const document = {
    spdxVersion: SPDX_VERSION,
    dataLicense: "CC0-1.0",
    SPDXID: "SPDXRef-DOCUMENT",
    name: `mail-fabric-${version}`,
    documentNamespace: `https://spdx.org/spdxdocs/mail-fabric-${encodeURIComponent(version)}-${commit.slice(0, 12)}`,
    creationInfo: {
      created,
      creators: ["Tool: mail-fabric-release-sbom"],
      comment:
        "Generated from package-lock.json, go.sum and Cargo.lock. Licenses are NOASSERTION; npm and Go relationships are a flat inventory.",
    },
    documentDescribes: [rootPackage.SPDXID],
    packages,
    relationships,
  };

  const out = path.resolve(REPO_ROOT, opts.out);
  writeText(out, `${JSON.stringify(document, null, 2)}\n`);

  const counts = {
    npm: npm.length,
    golang: go.length,
    cargo: rust.all.filter((pkg) => pkg.source === null || pkg.source.includes("registry+")).length,
  };
  console.log("mail-fabric SPDX SBOM");
  console.log(`version: ${version}`);
  console.log(`commit: ${commit}`);
  console.log(`created: ${created}`);
  console.log(`packages: ${packages.length} (npm ${counts.npm}, go ${counts.golang}, rust ${counts.cargo})`);
  console.log(`relationships: ${relationships.length}`);
  console.log(`output: ${repoRelative(out)}`);
  if (!fs.existsSync(out)) throw new Error(`SBOM was not written: ${out}`);
  return 0;
}

try {
  process.exitCode = main(process.argv.slice(2));
} catch (error) {
  console.error(`error: ${error.message}`);
  process.exitCode = 2;
}
