#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
BINARY="$ROOT/target/release/host-agent"
if [[ ! -x "$BINARY" ]]; then
  echo "Build first: cargo build --release -p host-agent" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
export SOCKET_PATH="$TMP_DIR/agent.sock"
export SOCKET_GROUP=-1
export PEERS_DIR="$TMP_DIR/peers"
export PUBLIC_ENDPOINT=203.0.113.10
mkdir -p "$PEERS_DIR"

"$BINARY" --serve >"$TMP_DIR/agent.log" 2>&1 &
AGENT_PID=$!
cleanup() {
  kill "$AGENT_PID" 2>/dev/null || true
  wait "$AGENT_PID" 2>/dev/null || true
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

for _ in $(seq 1 50); do
  [[ -S "$SOCKET_PATH" ]] && break
  sleep 0.1
done
if [[ ! -S "$SOCKET_PATH" ]]; then
  cat "$TMP_DIR/agent.log" >&2
  echo "Rust host-agent did not create its Unix socket" >&2
  exit 1
fi

python3 - <<'PY'
import json
import os
import socket
import stat

path = os.environ["SOCKET_PATH"]
mode = stat.S_IMODE(os.stat(path).st_mode)
assert mode == 0o660, oct(mode)

client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
client.settimeout(3)
client.connect(path)
client.sendall(b'{"operation":"settings"}\n')
reply = bytearray()
while not reply.endswith(b"\n"):
    chunk = client.recv(8192)
    if not chunk:
        raise RuntimeError("agent closed the socket before completing its response")
    reply.extend(chunk)
client.close()

result = json.loads(reply)
assert result["endpoint"] == "203.0.113.10", result
assert result["socket_group"] == -1, result
assert result["hysteria_stats_secret_present"] is False, result
assert result["mtproto_api_token_present"] is False, result
print(json.dumps({
    "socket_mode": oct(mode),
    "endpoint": result["endpoint"],
    "stats_secret_exposed": False,
    "mtproto_token_exposed": False,
}, sort_keys=True))
PY

\n