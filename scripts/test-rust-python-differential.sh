#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${1:-$ROOT/target/release/panel-web}"
PYTHON_EXE="${PYTHON_REFERENCE_EXE:-python3}"
PYTHON_ROOT="${PYTHON_REFERENCE_ROOT:-$ROOT}"
PYTHON_IS_WINDOWS=0
if [[ "$PYTHON_EXE" == *.exe ]]; then
  PYTHON_IS_WINDOWS=1
fi

[[ -x "$BIN" ]] || { echo "Rust panel binary not found: $BIN" >&2; exit 1; }
if [[ "$PYTHON_EXE" == */* ]]; then
  [[ -x "$PYTHON_EXE" ]] || { echo "Reference Python not found: $PYTHON_EXE" >&2; exit 1; }
else
  command -v "$PYTHON_EXE" >/dev/null || { echo "Reference Python not found: $PYTHON_EXE" >&2; exit 1; }
fi
command -v curl >/dev/null || { echo "curl is required" >&2; exit 1; }
if [[ "$PYTHON_IS_WINDOWS" == 1 ]]; then
  command -v wslpath >/dev/null || { echo "wslpath is required for Windows Python" >&2; exit 1; }
  PYTHON_ROOT="${PYTHON_REFERENCE_ROOT:-$(wslpath -w "$ROOT")}"
fi

TMP="$(mktemp -d "$ROOT/.tmp-diff-run.XXXXXX")"
PORT="$((22000 + $$ % 30000))"
AGENT_SOCKET="/tmp/awg-panel-diff-agent-$$.sock"
PID=""
AGENT_PID=""
cleanup() {
  if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
    kill -TERM "$PID" 2>/dev/null || true
    wait "$PID" 2>/dev/null || true
  fi
  if [[ -n "$AGENT_PID" ]] && kill -0 "$AGENT_PID" 2>/dev/null; then
    kill -TERM "$AGENT_PID" 2>/dev/null || true
    wait "$AGENT_PID" 2>/dev/null || true
  fi
  rm -f "$AGENT_SOCKET"
  rm -rf "$TMP"
}
trap cleanup EXIT

export DATA_DIR="$TMP/rust-data"
export SESSION_SECRET="0123456789abcdef0123456789abcdef"
export ADMIN_PASSWORD="temporary-smoke-password"
export ADMIN_LOGIN="smoke-admin"
export AGENT_SOCKET
export AGENT_TIMEOUT=1
export AUDIT_LOG="$TMP/rust-data/audit.log"
export MOCK_AGENT_LOG="$TMP/rust-agent-requests.jsonl"
export PANEL_BIND=127.0.0.1
export PANEL_PORT="$PORT"

cd "$TMP"
python3 "$ROOT/scripts/mock_agent.py" "$AGENT_SOCKET" >"$TMP/mock-agent.log" 2>&1 &
AGENT_PID=$!
for _ in $(seq 1 50); do
  [[ -S "$AGENT_SOCKET" ]] && break
  sleep 0.1
done
[[ -S "$AGENT_SOCKET" ]] || { cat "$TMP/mock-agent.log" >&2; echo "Mock host-agent did not become ready" >&2; exit 1; }
"$BIN" >"$TMP/rust-panel.log" 2>&1 &
PID=$!

READY=0
for _ in $(seq 1 150); do
  if curl --silent --fail "http://127.0.0.1:$PORT/healthz" >/dev/null; then
    READY=1
    break
  fi
  if ! kill -0 "$PID" 2>/dev/null; then
    cat "$TMP/rust-panel.log" >&2
    exit 1
  fi
  sleep 0.1
done
if [[ "$READY" != 1 ]]; then
  cat "$TMP/rust-panel.log" >&2
  echo "Rust panel did not become ready" >&2
  exit 1
fi

SCRIPT_ARG="$ROOT/scripts/differential_http.py"
RUST_DB_ARG="$TMP/rust-data/panel.sqlite3"
DIFF_ARGS=(--python-root "$PYTHON_ROOT" --rust-url "http://127.0.0.1:$PORT" --rust-db "$RUST_DB_ARG")
if [[ "$PYTHON_IS_WINDOWS" == 1 ]]; then
  SCRIPT_ARG="$(wslpath -w "$SCRIPT_ARG")"
  RUST_DB_ARG="$(wslpath -w "$RUST_DB_ARG")"
  DIFF_ARGS=(--python-root "$PYTHON_ROOT" --rust-url "http://127.0.0.1:$PORT" --rust-db "$RUST_DB_ARG" --rust-wsl-root "$ROOT")
fi
if ! "$PYTHON_EXE" "$SCRIPT_ARG" "${DIFF_ARGS[@]}"; then
  cat "$TMP/rust-panel.log" >&2
  exit 1
fi
