#!/usr/bin/env node
// Placeholder for the test-only signer service. The real service is added in
// the implementation commit; it will expose /health, /sign, /send and /probe on
// loopback only and will hold a synthetic SAK, never a production key.

process.stderr.write("win-a-test signer: WIP scaffold; not implemented yet.\n");
process.exitCode = 2;
