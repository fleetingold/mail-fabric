#!/usr/bin/env node
// WIP entry point for the win-a-test broker + signer harness.
// The full commands are implemented in the follow-up commit; this marker keeps
// the branch buildable and documents the intended surface.
//
//   node scripts/win-a-test/win-a-test.mjs <setup|start|health|test|status|stop|clean>

process.stderr.write(
  [
    "win-a-test: WIP scaffold; commands are not implemented yet.",
    "Planned: setup, start, health, test, status, stop, clean.",
    "Runtime state will stay outside the repository.",
    "",
  ].join("\n")
);
process.exitCode = 2;
