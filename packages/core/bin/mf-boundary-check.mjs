#!/usr/bin/env node
// Stable core CLI entry (M3): delegates to the read-only boundary guard.
// The guard's module import does not auto-run when it is not argv[1], so this
// wrapper calls main() explicitly with the wrapper's arguments.

import { main } from "../conformance/bin/mf-boundary-check.mjs";

process.exitCode = main(process.argv.slice(2));
