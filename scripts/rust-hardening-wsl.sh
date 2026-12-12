#!/usr/bin/env bash
# WSL/unix runtime checks for the Rust mTLS + Windows named-pipe ACL hardening.
#
# Run this from WSL (or any Linux/POSIX host) on the desktop that has the
# toolchain; it is intentionally deferred to the desktop-5656 session because
# this repository's Windows agent runs the Windows side only.
#
# What it verifies on a POSIX host:
#   - the whole Rust test suite, including the mTLS matrix and the POSIX
#     AF_UNIX listen/connect round-trip (`transport::unix::tests`)
#   - a release build
#   - the end-to-end mTLS check (`tests/mtls-e2e.mjs`) over tls:// and wss://
#
# What it explicitly reports NOT_RUN on a POSIX host:
#   - Windows named-pipe live DACL (Windows kernel object)
#   - Everyone/ANONYMOUS LOGON negative checks on the live pipe DACL
#   - a connection attempt under the Windows LOCAL SYSTEM token
#
# Usage:
#   bash scripts/rust-hardening-wsl.sh [evidence-dir]
#
# Exit codes: 0 all runnable checks passed; 1 a runnable check failed;
#             2 not running on a POSIX host (nothing executed).

set -u -o pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUST_DIR="$ROOT/packages/core/impl/rust"
OUT_DIR="${1:-$HOME/obs/evidence/rust-mtls-acl-20261213}"
mkdir -p "$OUT_DIR"
LOG="$OUT_DIR/wsl-cargo-test.log"
E2E_JSON="$OUT_DIR/wsl-mtls-e2e.json"
SUMMARY="$OUT_DIR/wsl-summary.txt"
status=0

host="$(uname -s 2>/dev/null || echo unknown)"
case "$host" in
  Linux*|Darwin*) ;;
  *)
    {
      echo "NOT_RUN rust-hardening-wsl: host is $host, not a POSIX runtime"
      echo "NOT_RUN acl.windows.named_pipe.live_dacl: requires Windows"
      echo "NOT_RUN acl.windows.system_token_connect: requires Windows SYSTEM token"
    } | tee "$SUMMARY"
    exit 2
    ;;
esac

echo "rust-hardening-wsl: root=$ROOT host=$host" | tee "$SUMMARY"
echo "rust-hardening-wsl: evidence=$OUT_DIR" | tee -a "$SUMMARY"
echo "rust-hardening-wsl: user=$(id -un 2>/dev/null || echo unknown) uid=$(id -u 2>/dev/null || echo unknown)" | tee -a "$SUMMARY"

if ! command -v cargo >/dev/null 2>&1; then
  echo "FAIL rust-hardening-wsl: cargo is not on PATH" | tee -a "$SUMMARY"
  exit 1
fi

echo "rust-hardening-wsl: cargo test (mTLS matrix + unix socket round-trip)" | tee -a "$SUMMARY"
if (cd "$RUST_DIR" && CARGO_INCREMENTAL=0 cargo test --no-fail-fast 2>&1 | tee "$LOG"); then
  echo "PASS cargo.test" | tee -a "$SUMMARY"
else
  echo "FAIL cargo.test; log: $LOG" | tee -a "$SUMMARY"
  status=1
fi

echo "rust-hardening-wsl: cargo build --release" | tee -a "$SUMMARY"
if (cd "$RUST_DIR" && CARGO_INCREMENTAL=0 cargo build --release 2>&1 | tee -a "$LOG"); then
  echo "PASS cargo.build.release" | tee -a "$SUMMARY"
else
  echo "FAIL cargo.build.release; log: $LOG" | tee -a "$SUMMARY"
  status=1
fi

BIN="$RUST_DIR/target/release/mf-broker"
if command -v node >/dev/null 2>&1; then
  echo "rust-hardening-wsl: node tests/mtls-e2e.mjs (tls:// + wss:// mTLS)" | tee -a "$SUMMARY"
  if (cd "$ROOT" && node packages/core/impl/rust/tests/mtls-e2e.mjs --bin "$BIN" --out "$E2E_JSON" 2>&1 | tee -a "$LOG"); then
    echo "PASS mtls-e2e; json: $E2E_JSON" | tee -a "$SUMMARY"
  else
    echo "FAIL mtls-e2e; json: $E2E_JSON" | tee -a "$SUMMARY"
    status=1
  fi
else
  echo "NOT_RUN mtls.e2e: node is not on PATH (cargo test still covers the matrix)" | tee -a "$SUMMARY"
fi

# Platform-dependent checks: recorded, never silently skipped.
{
  echo "NOT_RUN acl.windows.named_pipe.live_dacl: WSL/unix host has no Windows named-pipe kernel objects"
  echo "NOT_RUN acl.windows.everyone_anonymous: live DACL negative checks require Windows"
  echo "NOT_RUN acl.windows.system_token_connect: requires a Windows LOCAL SYSTEM token"
} | tee -a "$SUMMARY"

echo "rust-hardening-wsl: status=$status" | tee -a "$SUMMARY"
exit "$status"
