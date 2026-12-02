#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
command -v systemd-analyze >/dev/null 2>&1 || { echo "systemd-analyze is required" >&2; exit 2; }

AGENT_BIN="$ROOT/target/debug/host-agent"
PANEL_BIN="$ROOT/target/debug/panel-web"
[[ -x "$AGENT_BIN" && -x "$PANEL_BIN" ]] || {
    echo "Build first: cargo build -p host-agent -p panel-web" >&2
    exit 1
}

temporary_dir="$(mktemp -d)"
trap 'rm -rf -- "$temporary_dir"' EXIT

sed "s|^ExecStart=.*|ExecStart=$AGENT_BIN --serve|" \
    "$ROOT/host-agent/awg-panel-agent.service" > "$temporary_dir/awg-panel-agent.service"
sed "s|^ExecStart=.*|ExecStart=$PANEL_BIN|" \
    "$ROOT/deploy/awg-panel.service" > "$temporary_dir/awg-panel.service"
sed "s|^ExecStart=.*|ExecStart=$AGENT_BIN --backup|" \
    "$ROOT/host-agent/awg-panel-backup-rust.service" > "$temporary_dir/awg-panel-backup.service"
cp "$ROOT/host-agent/awg-panel-backup-rust.timer" "$temporary_dir/awg-panel-backup.timer"
chmod 0644 "$temporary_dir"/*

systemd-analyze verify \
    "$temporary_dir/awg-panel-agent.service" \
    "$temporary_dir/awg-panel.service" \
    "$temporary_dir/awg-panel-backup.service" \
    "$temporary_dir/awg-panel-backup.timer"
echo "Rust production systemd units: PASS"
