#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${1:-$ROOT/target/release/panel-web}"
if [[ ! -x "$BIN" ]]; then
  echo "Rust panel binary not found or not executable: $BIN" >&2
  exit 1
fi
command -v curl >/dev/null || { echo "curl is required" >&2; exit 1; }

TMP="$(mktemp -d)"
PORT="$((20000 + $$ % 30000))"
PID=""
cleanup() {
  if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
    kill -TERM "$PID" 2>/dev/null || true
    wait "$PID" 2>/dev/null || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT

export DATA_DIR="$TMP/data"
export SESSION_SECRET="0123456789abcdef0123456789abcdef"
export ADMIN_PASSWORD="temporary-smoke-password"
export ADMIN_LOGIN="smoke-admin"
export AGENT_SOCKET="$TMP/nonexistent-agent.sock"
export AGENT_TIMEOUT=1
export AUDIT_LOG="$TMP/audit.log"
export PANEL_BIND=127.0.0.1
export PANEL_PORT="$PORT"

# Run from outside the repository: the release binary must carry its templates.
cd "$TMP"
"$BIN" >"$TMP/panel.log" 2>&1 &
PID=$!

READY=0
for _ in $(seq 1 120); do
  if curl --silent --fail "http://127.0.0.1:$PORT/healthz" >"$TMP/health.json"; then
    READY=1
    break
  fi
  if ! kill -0 "$PID" 2>/dev/null; then
    cat "$TMP/panel.log" >&2
    exit 1
  fi
  sleep 0.1
done
if [[ "$READY" != 1 ]]; then
  cat "$TMP/panel.log" >&2
  echo "Rust panel did not become ready" >&2
  exit 1
fi

grep -q '"status":"ok"' "$TMP/health.json"
curl --silent --fail "http://127.0.0.1:$PORT/login" >"$TMP/login.html"
grep -q 'name="csrf_token"' "$TMP/login.html"
curl --silent --fail "http://127.0.0.1:$PORT/static/styles.css" >"$TMP/styles.css"
grep -q '\.login-shell' "$TMP/styles.css"

kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust panel startup smoke test passed (healthz, embedded login template, CSS, graceful shutdown)."
