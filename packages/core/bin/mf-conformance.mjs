#!/usr/bin/env node
// Stable core CLI entry (M3): delegates to the language-neutral conformance
// harness. Keep this wrapper dependency-free so `node packages/core/bin/...`
// works without an npm install.
import "../conformance/bin/mf-conformance.mjs";
