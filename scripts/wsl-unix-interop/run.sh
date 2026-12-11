#!/usr/bin/env bash
# WSL/Linux AF_UNIX interop runner for the frozen mf/1.0.0 transport profile.
#
# Runs one transport server and the other implementation's client over a real
# AF_UNIX socket, in both directions, using the repo's test-only fixture helpers
# (packages/core/conformance/l3/fixtures.mjs). Sockets and journal state stay under /tmp.
# No TCP, no named pipe, no port 3080, no mailbox/role/credential access.
#
# Requirements inside WSL/Linux:
#   - a Linux Node executable (--node / MF_NODE)
#   - a Linux mf-broker binary built from this repo (--go / MF_GO_BIN)
#
# Usage:
#   bash scripts/wsl-unix-interop/run.sh \
#     --node /path/to/linux/node \
#     --go /tmp/mf-broker \
#     [--repo /mnt/c/.../mail-fabric] \
#     [--out /tmp/mf-unix-interop-<stamp>] \
#     [--evidence /mnt/c/.../evidence]
#
# Exit 0 only when every check passes. The summary is written to
# <out>/summary.json (and to <evidence>/run-<stamp>/summary.json when --evidence
# is supplied; raw logs are copied there too).
set -u

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
DEFAULT_REPO=$(cd "$SCRIPT_DIR/../.." && pwd)

NODE=${MF_NODE:-}
GO_BIN=${MF_GO_BIN:-}
REPO=${MF_REPO:-$DEFAULT_REPO}
OUT=${MF_OUT:-}
EVIDENCE=${MF_EVIDENCE:-}

while [ $# -gt 0 ]; do
  case "$1" in
    --node) NODE=${2:-}; shift 2 ;;
    --go) GO_BIN=${2:-}; shift 2 ;;
    --repo) REPO=${2:-}; shift 2 ;;
    --out) OUT=${2:-}; shift 2 ;;
    --evidence) EVIDENCE=${2:-}; shift 2 ;;
    -h|--help) sed -n '2,30p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [ -z "$NODE" ]; then
  NODE=$(command -v node || true)
fi
if [ -z "$NODE" ] || [ ! -x "$NODE" ]; then
  echo "ERROR: Linux node not found; pass --node <path> or set MF_NODE" >&2
  exit 2
fi
if [ -z "$GO_BIN" ] || [ ! -x "$GO_BIN" ]; then
  echo "ERROR: Linux mf-broker binary not found; pass --go <path> or set MF_GO_BIN" >&2
  echo "       build it on a Go host with: GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o mf-broker ./cmd/mf-broker" >&2
  exit 2
fi

STAMP=$(date -u +%Y%m%dT%H%M%SZ)-$$
if [ -z "$OUT" ]; then
  OUT="/tmp/mf-unix-interop-$STAMP"
fi
mkdir -p "$OUT"
LOG="$OUT/run.log"
exec > >(tee -a "$LOG") 2>&1
export PS4='+ $(date -u +%H:%M:%S) '
set -x

FAILS=0
PIDS=""
L() { echo; echo "=== $* ==="; }
note_fail() { echo "FAILED: $*"; FAILS=$((FAILS + 1)); }
cleanup() {
  local rc=$?
  set +x
  for p in $PIDS; do kill -TERM "$p" 2>/dev/null || true; done
  sleep 0.3
  for p in $PIDS; do kill -KILL "$p" 2>/dev/null || true; done
  echo "SCRIPT_EXIT=$rc FAILS=$FAILS OUT=$OUT"
}
trap cleanup EXIT

wait_ready() {
  local pid="$1" log="$2" i
  for i in $(seq 1 300); do
    grep -q '^MF_TRANSPORT_READY ' "$log" 2>/dev/null && return 0
    kill -0 "$pid" 2>/dev/null || return 1
    sleep 0.1
  done
  return 1
}

stop_server() {
  local pid="$1" i
  kill -TERM "$pid" 2>/dev/null || true
  for i in $(seq 1 50); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
  kill -KILL "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
}

L "environment (Linux/WSL side)"
uname -a
id
cat /etc/os-release 2>/dev/null || true
getconf GNU_LIBC_VERSION 2>/dev/null || true
echo "OUT=$OUT"
echo "REPO=$REPO"
echo "NODE=$NODE"
echo "GO_BIN=$GO_BIN"
"$NODE" --version || note_fail "Linux node is not executable"
command -v go >/dev/null 2>&1 && go version || echo "go-in-wsl: NOT_INSTALLED (test uses a prebuilt linux/amd64 binary)"
if command -v file >/dev/null 2>&1; then file "$GO_BIN"; fi
"$GO_BIN" --version || note_fail "Go binary --version failed"

L "transport-status (platform-aware matrix)"
"$NODE" "$REPO/packages/core/impl/node/src/main.mjs" transport-status >"$OUT/node-status.json" 2>"$OUT/node-status.err"
echo "node-status exit=$?"
"$GO_BIN" transport-status >"$OUT/go-status.json" 2>"$OUT/go-status.err"
echo "go-status exit=$?"

L "fixtures via packages/core/conformance/l3/fixtures.mjs"
MF_REPO="$REPO" MF_OUT="$OUT" "$NODE" "$SCRIPT_DIR/gen-fixtures.mjs" >"$OUT/gen-fixtures.out" 2>"$OUT/gen-fixtures.err"
GEN_RC=$?
echo "gen-fixtures exit=$GEN_RC"
[ "$GEN_RC" -eq 0 ] || note_fail "fixture generation failed"
sha256sum "$GO_BIN" "$OUT/trust.json" "$OUT/node-to-go.json" "$OUT/go-to-node.json" >"$OUT/sha256.txt" 2>&1 || true

L "case A: Go server <- Node client"
"$GO_BIN" transport-serve --listen "unix://$OUT/go.sock" --trust "$OUT/trust.json" \
  --state-dir "$OUT/state-go" --realm wsl-b >"$OUT/go-server.out" 2>"$OUT/go-server.err" &
GO_PID=$!
PIDS="$PIDS $GO_PID"
if wait_ready "$GO_PID" "$OUT/go-server.out"; then echo "go-server ready"; else note_fail "go server not ready"; fi
stat -c '%F %a %U:%G %n' "$OUT/go.sock" >"$OUT/go-socket-stat.txt" 2>&1 || note_fail "go.sock missing"
if command -v ss >/dev/null 2>&1; then ss -xl 2>/dev/null | grep -F "$OUT/go.sock" >"$OUT/ss-go.txt" 2>&1 || true; fi

"$NODE" "$REPO/packages/core/impl/node/src/main.mjs" transport-send --endpoint "unix://$OUT/go.sock" \
  --handshake-only >"$OUT/node-hello-go.json" 2>"$OUT/node-hello-go.err"
echo "node-hello-go exit=$?"
"$NODE" "$REPO/packages/core/impl/node/src/main.mjs" transport-send --endpoint "unix://$OUT/go.sock" \
  --envelope-file "$OUT/node-to-go.json" >"$OUT/node-send-1.json" 2>"$OUT/node-send-1.err"
echo "node-send-1 exit=$?"
"$NODE" "$REPO/packages/core/impl/node/src/main.mjs" transport-send --endpoint "unix://$OUT/go.sock" \
  --envelope-file "$OUT/node-to-go.json" >"$OUT/node-send-2.json" 2>"$OUT/node-send-2.err"
echo "node-send-2 exit=$?"

"$NODE" "$REPO/packages/core/impl/node/src/main.mjs" transport-spool --state-dir "$OUT/state-go" >"$OUT/go-spool-node.json" 2>"$OUT/go-spool-node.err"
echo "go-spool-via-node exit=$?"
"$GO_BIN" transport-spool --state-dir "$OUT/state-go" >"$OUT/go-spool-go.json" 2>"$OUT/go-spool-go.err"
echo "go-spool-via-go exit=$?"
wc -l "$OUT/state-go/transport-journal.jsonl" >"$OUT/go-journal-lines.txt" 2>&1 || echo "missing journal" >"$OUT/go-journal-lines.txt"
stop_server "$GO_PID"

L "case B: Node server <- Go client"
"$NODE" "$REPO/packages/core/impl/node/src/main.mjs" transport-serve --listen "unix://$OUT/node.sock" \
  --trust "$OUT/trust.json" --state-dir "$OUT/state-node" --realm wsl-b >"$OUT/node-server.out" 2>"$OUT/node-server.err" &
NODE_PID=$!
PIDS="$PIDS $NODE_PID"
if wait_ready "$NODE_PID" "$OUT/node-server.out"; then echo "node-server ready"; else note_fail "node server not ready"; fi
stat -c '%F %a %U:%G %n' "$OUT/node.sock" >"$OUT/node-socket-stat.txt" 2>&1 || note_fail "node.sock missing"
if command -v ss >/dev/null 2>&1; then ss -xl 2>/dev/null | grep -F "$OUT/node.sock" >"$OUT/ss-node.txt" 2>&1 || true; fi

"$GO_BIN" transport-send --endpoint "unix://$OUT/node.sock" --handshake-only >"$OUT/go-hello-node.json" 2>"$OUT/go-hello-node.err"
echo "go-hello-node exit=$?"
"$GO_BIN" transport-send --endpoint "unix://$OUT/node.sock" \
  --envelope-file "$OUT/go-to-node.json" >"$OUT/go-send-1.json" 2>"$OUT/go-send-1.err"
echo "go-send-1 exit=$?"
"$GO_BIN" transport-send --endpoint "unix://$OUT/node.sock" \
  --envelope-file "$OUT/go-to-node.json" >"$OUT/go-send-2.json" 2>"$OUT/go-send-2.err"
echo "go-send-2 exit=$?"

"$NODE" "$REPO/packages/core/impl/node/src/main.mjs" transport-spool --state-dir "$OUT/state-node" >"$OUT/node-spool-node.json" 2>"$OUT/node-spool-node.err"
echo "node-spool-via-node exit=$?"
"$GO_BIN" transport-spool --state-dir "$OUT/state-node" >"$OUT/node-spool-go.json" 2>"$OUT/node-spool-go.err"
echo "node-spool-via-go exit=$?"
wc -l "$OUT/state-node/transport-journal.jsonl" >"$OUT/node-journal-lines.txt" 2>&1 || echo "missing journal" >"$OUT/node-journal-lines.txt"
stop_server "$NODE_PID"

L "socket type evidence (captured while each server was listening)"
{
  if [ -s "$OUT/go-socket-stat.txt" ]; then echo "go.sock: $(awk '{print $1}' "$OUT/go-socket-stat.txt")"; else echo "go.sock: MISSING"; fi
  if [ -s "$OUT/node-socket-stat.txt" ]; then echo "node.sock: $(awk '{print $1}' "$OUT/node-socket-stat.txt")"; else echo "node.sock: MISSING"; fi
} >"$OUT/socket-types.txt"
cat "$OUT/socket-types.txt"

SUMMARY_DIR="$OUT"
if [ -n "$EVIDENCE" ]; then
  L "copy raw evidence to $EVIDENCE"
  RUN_EV="$EVIDENCE/run-$STAMP"
  mkdir -p "$RUN_EV/raw"
  rm -f "$OUT"/*.sock
  cp -r "$OUT"/. "$RUN_EV/raw"/ || note_fail "copying raw evidence failed"
  printf '%s\n' "$RUN_EV" >"$EVIDENCE/latest-run.txt"
  SUMMARY_DIR="$RUN_EV"
fi

L "summarize"
"$NODE" "$SCRIPT_DIR/summarize.mjs" "$(if [ -n "$EVIDENCE" ]; then echo "$RUN_EV/raw"; else echo "$OUT"; fi)" "$SUMMARY_DIR" >"$SUMMARY_DIR/summary.log" 2>&1
SUM_RC=$?
cat "$SUMMARY_DIR/summary.log"
echo "SUMMARY_EXIT=$SUM_RC"
[ "$SUM_RC" -eq 0 ] || note_fail "summary reported failures"

exit "$SUM_RC"
