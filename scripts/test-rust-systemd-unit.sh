#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
AGENT_UNIT="$ROOT/host-agent/awg-panel-agent.service"
PEERS_UNIT="$ROOT/host-agent/awg-panel-peers-rust.service"
PANEL_UNIT="$ROOT/deploy/awg-panel.service"
BACKUP_UNIT="$ROOT/host-agent/awg-panel-backup-rust.service"
BACKUP_TIMER="$ROOT/host-agent/awg-panel-backup-rust.timer"
AGENT_BIN="$ROOT/target/debug/host-agent"
PANEL_BIN="$ROOT/target/debug/panel-web"

command -v systemd-analyze >/dev/null 2>&1 || {
  echo "systemd-analyze is required" >&2
  exit 2
}
[[ -f "$AGENT_UNIT" ]] || { echo "Rust host-agent unit is missing" >&2; exit 1; }
[[ -f "$PEERS_UNIT" ]] || { echo "Rust peers unit is missing" >&2; exit 1; }
[[ -f "$PANEL_UNIT" ]] || { echo "Rust panel unit is missing" >&2; exit 1; }
[[ -f "$BACKUP_UNIT" ]] || { echo "Rust backup service unit is missing" >&2; exit 1; }
[[ -f "$BACKUP_TIMER" ]] || { echo "Rust backup timer unit is missing" >&2; exit 1; }
[[ -x "$AGENT_BIN" ]] || {
  echo "Build both binaries first: cargo build -p host-agent -p panel-web" >&2
  exit 1
}
[[ -x "$PANEL_BIN" ]] || {
  echo "Build both binaries first: cargo build -p host-agent -p panel-web" >&2
  exit 1
}

temporary_dir="$(mktemp -d)"
temporary_agent_unit="$temporary_dir/awg-panel-agent.service"
temporary_peers_unit="$temporary_dir/awg-panel-peers.service"
temporary_panel_unit="$temporary_dir/awg-panel.service"
temporary_backup_unit="$temporary_dir/awg-panel-backup.service"
temporary_backup_timer="$temporary_dir/awg-panel-backup.timer"
cleanup() { rm -rf -- "$temporary_dir"; }
trap cleanup EXIT

sed "s|^ExecStart=.*|ExecStart=$AGENT_BIN --serve|" "$AGENT_UNIT" >"$temporary_agent_unit"
sed "s|^ExecStart=.*|ExecStart=$AGENT_BIN --apply|" "$PEERS_UNIT" >"$temporary_peers_unit"
sed "s|^ExecStart=.*|ExecStart=$PANEL_BIN|" "$PANEL_UNIT" >"$temporary_panel_unit"
sed "s|^ExecStart=.*|ExecStart=$AGENT_BIN --backup|" "$BACKUP_UNIT" >"$temporary_backup_unit"
cp "$BACKUP_TIMER" "$temporary_backup_timer"
# The validation runs on developer machines that do not have the production
# engine or systemd units installed. Provide inert dependency unit definitions
# in the temporary search path so verify can resolve Requires=/After= names.
cat >"$temporary_dir/awg-quick@awg0.service" <<'EOF'
[Unit]
Description=Validation stub for AmneziaWG
[Service]
Type=oneshot
ExecStart=/usr/bin/true
EOF
chmod 0644 "$temporary_agent_unit" "$temporary_peers_unit" "$temporary_panel_unit" \
  "$temporary_backup_unit" "$temporary_backup_timer"
SYSTEMD_UNIT_PATH="$temporary_dir:/etc/systemd/system:/lib/systemd/system" \
  systemd-analyze verify "$temporary_agent_unit" "$temporary_peers_unit" \
  "$temporary_panel_unit" "$temporary_backup_unit" "$temporary_backup_timer"
echo "Production Rust host-agent, peers, panel and backup service/timer unit syntax: PASS"
