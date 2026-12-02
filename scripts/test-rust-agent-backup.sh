#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TEMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TEMP_DIR"' EXIT

mkdir -p "$TEMP_DIR/peers"
touch "$TEMP_DIR/peers/.lock"
chmod 600 "$TEMP_DIR/peers/.lock"
printf 'backup-test-key\n' > "$TEMP_DIR/backup.key"
chmod 600 "$TEMP_DIR/backup.key"
printf '[Interface]\nAddress = 10.66.0.1/24\n' > "$TEMP_DIR/awg0.conf"
printf 'peer-test\n' > "$TEMP_DIR/peers/alice.conf"
python3 - "$TEMP_DIR/panel.sqlite3" <<'PY'
import sqlite3, sys
db = sqlite3.connect(sys.argv[1])
db.execute("CREATE TABLE backup_probe(value TEXT)")
db.execute("INSERT INTO backup_probe VALUES ('before')")
db.commit()
db.close()
PY

cat > "$TEMP_DIR/agent.conf" <<EOF
BACKUP_SOURCE_DB=$TEMP_DIR/panel.sqlite3
BACKUP_DIR=$TEMP_DIR/backups
BACKUP_KEY_FILE=$TEMP_DIR/backup.key
BACKUP_RETENTION=2
INTERFACE_CONFIG=$TEMP_DIR/awg0.conf
PEERS_DIR=$TEMP_DIR/peers
PANEL_ENV=$TEMP_DIR/panel.env
HYSTERIA_CONFIG=$TEMP_DIR/hysteria.yaml
HYSTERIA_CERT=$TEMP_DIR/tls.crt
HYSTERIA_KEY=$TEMP_DIR/tls.key
TELEMT_CONFIG=$TEMP_DIR/telemt.toml
MTPROXYL_CONFIG=$TEMP_DIR/mtproto.conf
MTPROXYL_SYSCTL=$TEMP_DIR/mtproto-sysctl.conf
EOF

REPORT="$(AGENT_CONFIG="$TEMP_DIR/agent.conf" cargo run --quiet --manifest-path "$ROOT_DIR/Cargo.toml" -p host-agent -- --backup)"
ARCHIVE="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["archive"])' "$REPORT")"
test -s "$ARCHIVE"
case "$(basename "$ARCHIVE")" in
    awg-panel-????????-??????_?????????-*.tar.gz.enc) ;;
    *) echo "unexpected archive name: $ARCHIVE" >&2; exit 1 ;;
esac

if AGENT_CONFIG="$TEMP_DIR/agent.conf" cargo run --quiet --manifest-path "$ROOT_DIR/Cargo.toml" -p host-agent -- --restore >/dev/null 2>&1; then
    echo "--restore without an archive unexpectedly succeeded" >&2
    exit 1
fi

echo "native --backup CLI passed: $ARCHIVE"
