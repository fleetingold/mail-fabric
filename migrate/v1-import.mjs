#!/usr/bin/env node
// Deprecated compatibility entrypoint for the v1 importer.
//
// The canonical read-only adapter is now `adapters/dsh-v1/`. This file stays at
// the old path only so existing commands, scripts and external callers keep
// working during the M2 transition. It contains no import logic of its own and
// delegates to the adapter CLI; `migrate/fixtures/v1-sample.jsonl` is kept as a
// byte-identical compatibility copy of the synthetic fixture.
//
// This path is outside the core/adapter boundary scan: core and impl code must
// not import it or the adapter.

import { main } from "../adapters/dsh-v1/v1-import.mjs";

process.exitCode = main(process.argv.slice(2));
