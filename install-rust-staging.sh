#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PROFILE="full"
IMPORT_DB=1

usage() {
    cat <<'EOF'
Usage: sudo bash install-rust-staging.sh [--profile full|hysteria|amnezia|mtproto] [--no-db-import]

Installs the Rust panel beside the existing Python/Docker panel.
It uses isolated users, directories, database, socket, mock engine commands,
and loopback port 44091. It does not stop or replace Python or upstream services.
EOF
}

while (($#)); do
    case "$1" in
        --profile)
            [[ $# -ge 2 ]] || { usage >&2; exit 2; }
            PROFILE="$2"
            shift 2
            ;;
        --no-db-import)
            IMPORT_DB=0
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

[[ $EUID -eq 0 ]] || { echo "Run as root" >&2; exit 1; }
for command in python3 openssl systemctl systemd-analyze curl install getent groupadd useradd ss; do
    command -v "$command" >/dev/null || { echo "Required command not found: $command" >&2; exit 1; }
done

AGENT_SOURCE="$ROOT/target/release/host-agent"
PANEL_SOURCE="$ROOT/target/release/panel-web"
PROFILE_SOURCE="$ROOT/config/profiles.json"
[[ -x "$AGENT_SOURCE" ]] || { echo "Build first: cargo build --release --workspace" >&2; exit 1; }
[[ -x "$PANEL_SOURCE" ]] || { echo "Build first: cargo build --release --workspace" >&2; exit 1; }
[[ -f "$PROFILE_SOURCE" ]] || { echo "Missing config/profiles.json" >&2; exit 1; }

python3 - "$PROFILE_SOURCE" "$PROFILE" <<'PY'
import json
import sys

manifest = json.load(open(sys.argv[1], encoding="utf-8"))
profile = sys.argv[2]
if manifest.get("schema_version") != 1:
    raise SystemExit("Unsupported profiles.json schema_version")
if profile not in manifest.get("profiles", {}):
    raise SystemExit(f"Unknown profile: {profile}")
print("Selected profile:", profile, "components:", ", ".join(manifest["profiles"][profile]))
PY

if ! getent group awg-panel-rust >/dev/null; then
    groupadd --system awg-panel-rust
fi
if ! id awg-panel-rust >/dev/null 2>&1; then
    useradd --system --gid awg-panel-rust --home-dir /nonexistent --shell /usr/sbin/nologin awg-panel-rust
else
    usermod --gid awg-panel-rust awg-panel-rust
fi
SOCKET_GID="$(getent group awg-panel-rust | cut -d: -f3)"

install -d -o root -g root -m 0750 /etc/awg-panel-rust
install -d -o awg-panel-rust -g awg-panel-rust -m 0750 /var/lib/awg-panel-rust
install -d -o awg-panel-rust -g awg-panel-rust -m 0750 /var/log/awg-panel-rust
install -d -o root -g root -m 0700 /var/lib/awg-panel-rust-agent /var/backups/awg-panel-rust
install -d -o root -g root -m 0755 /usr/local/libexec/awg-panel-rust

install -o root -g root -m 0755 "$AGENT_SOURCE" /usr/local/bin/host-agent
install -o root -g root -m 0755 "$PANEL_SOURCE" /usr/local/bin/panel-web

if [[ ! -e /var/lib/awg-panel-rust/panel.sqlite3 ]]; then
    if ((IMPORT_DB)) && [[ -f /opt/awg-panel/data/panel.sqlite3 ]]; then
        python3 - /opt/awg-panel/data/panel.sqlite3 /var/lib/awg-panel-rust/panel.sqlite3 <<'PY'
import sqlite3
import sys

source = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
destination = sqlite3.connect(sys.argv[2])
source.backup(destination)
destination.close()
source.close()
PY
        echo "Imported a consistent SQLite snapshot from the Python panel."
    elif [[ -n "${RUST_ADMIN_PASSWORD:-}" ]]; then
        :
    else
        echo "No Rust database or source Python database found. Set RUST_ADMIN_PASSWORD for a new database." >&2
        exit 1
    fi
fi

if [[ -e /var/lib/awg-panel-rust/panel.sqlite3 ]]; then
    chown awg-panel-rust:awg-panel-rust /var/lib/awg-panel-rust/panel.sqlite3
    chmod 0600 /var/lib/awg-panel-rust/panel.sqlite3
    python3 - /var/lib/awg-panel-rust/panel.sqlite3 <<'PY'
import sqlite3
import sys

connection = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
result = connection.execute("PRAGMA quick_check").fetchone()[0]
connection.close()
if result != "ok":
    raise SystemExit(f"Rust staging SQLite quick_check failed: {result}")
PY
fi

if [[ ! -e /etc/awg-panel-rust/panel.env ]]; then
    SESSION_SECRET="$(openssl rand -hex 32)"
    {
        printf 'SESSION_SECRET=%s\n' "$SESSION_SECRET"
        printf 'ADMIN_LOGIN=admin\n'
        if [[ ! -e /var/lib/awg-panel-rust/panel.sqlite3 && -n "${RUST_ADMIN_PASSWORD:-}" ]]; then
            printf 'ADMIN_PASSWORD=%s\n' "$RUST_ADMIN_PASSWORD"
        fi
    } > /etc/awg-panel-rust/panel.env
fi
chown root:root /etc/awg-panel-rust/panel.env
chmod 0600 /etc/awg-panel-rust/panel.env

if [[ ! -e /etc/awg-panel-rust/backup.key ]]; then
    openssl rand -hex 32 > /etc/awg-panel-rust/backup.key
fi
chown root:root /etc/awg-panel-rust/backup.key
chmod 0600 /etc/awg-panel-rust/backup.key

if [[ ! -e /etc/awg-panel-rust/agent.conf ]]; then
    cat > /etc/awg-panel-rust/agent.conf <<EOF
AWG_BIN=/usr/local/libexec/awg-panel-rust/awg
IP_BIN=/usr/sbin/ip
FAIL2BAN_BIN=/usr/local/libexec/awg-panel-rust/fail2ban-client
INTERFACE=awg0
NETWORK=10.66.0.0/24
GATEWAY_ADDRESS=10.66.0.1
INTERFACE_CONFIG=/var/lib/awg-panel-rust-agent/awg0.conf
PEERS_DIR=/var/lib/awg-panel-rust-agent/peers
SOCKET_PATH=/run/awg-panel-rust/agent.sock
SOCKET_GROUP=${SOCKET_GID}
ENDPOINT_DEV=lo
PUBLIC_ENDPOINT=203.0.113.10
CLIENT_DNS=1.1.1.1
COMMAND_TIMEOUT=5
BACKUP_SOURCE_DB=/var/lib/awg-panel-rust/panel.sqlite3
BACKUP_DIR=/var/backups/awg-panel-rust
BACKUP_KEY_FILE=/etc/awg-panel-rust/backup.key
BACKUP_RETENTION=7
HYSTERIA_CONFIG=/var/lib/awg-panel-rust-agent/hysteria.yaml
HYSTERIA_CERT=/var/lib/awg-panel-rust-agent/tls.crt
HYSTERIA_SERVICE=awg-panel-rust-hysteria
HYSTERIA_SNI=
HYSTERIA_STATS_URL=
HYSTERIA_STATS_SECRET=
HYSTERIA_BIN=/usr/local/libexec/awg-panel-rust/hysteria
MTPROTO_API_URL=
MTPROTO_API_TOKEN=
MTPROTO_SERVICE=awg-panel-rust-telemt
OPENSSL_BIN=/usr/bin/openssl
SYSTEMCTL_BIN=/usr/bin/systemctl
EOF
fi
chown root:root /etc/awg-panel-rust/agent.conf
chmod 0600 /etc/awg-panel-rust/agent.conf
grep -qx 'AWG_BIN=/usr/local/libexec/awg-panel-rust/awg' /etc/awg-panel-rust/agent.conf || {
    echo "Existing staging agent.conf is not isolated (AWG_BIN mismatch); refusing to start." >&2
    exit 1
}
grep -qx 'SOCKET_PATH=/run/awg-panel-rust/agent.sock' /etc/awg-panel-rust/agent.conf || {
    echo "Existing staging agent.conf has a conflicting socket path; refusing to start." >&2
    exit 1
}
grep -qx "SOCKET_GROUP=${SOCKET_GID}" /etc/awg-panel-rust/agent.conf || {
    echo "Existing staging agent.conf has a mismatched socket group; refusing to start." >&2
    exit 1
}
grep -qx 'HYSTERIA_SERVICE=awg-panel-rust-hysteria' /etc/awg-panel-rust/agent.conf || {
    echo "Existing staging agent.conf is not isolated (Hysteria service mismatch); refusing to start." >&2
    exit 1
}
grep -qx 'MTPROTO_API_URL=' /etc/awg-panel-rust/agent.conf || {
    echo "Existing staging agent.conf must keep the Telemt API disabled; refusing to start." >&2
    exit 1
}

if [[ ! -e /var/lib/awg-panel-rust-agent/awg0.conf ]]; then
    cat > /var/lib/awg-panel-rust-agent/awg0.conf <<'EOF'
[Interface]
Address = 10.66.0.1/24
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
ListenPort = 42511
EOF
    chmod 0600 /var/lib/awg-panel-rust-agent/awg0.conf
fi
if [[ ! -e /var/lib/awg-panel-rust-agent/hysteria.yaml ]]; then
    cat > /var/lib/awg-panel-rust-agent/hysteria.yaml <<'EOF'
listen: :43522
auth:
  type: http
  http:
    url: https://staging.invalid/auth
obfs:
  type: salamander
  salamander:
    password: rust-staging-only-not-secret
masquerade:
  type: proxy
  proxy:
    url: https://example.com/
    rewriteHost: true
EOF
    chmod 0600 /var/lib/awg-panel-rust-agent/hysteria.yaml
fi
if [[ ! -e /var/lib/awg-panel-rust-agent/tls.crt ]]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -keyout /var/lib/awg-panel-rust-agent/tls.key \
        -out /var/lib/awg-panel-rust-agent/tls.crt \
        -subj /CN=staging.invalid -days 30 >/dev/null 2>&1
    chmod 0600 /var/lib/awg-panel-rust-agent/tls.key /var/lib/awg-panel-rust-agent/tls.crt
fi
install -d -o root -g root -m 0700 /var/lib/awg-panel-rust-agent/peers

cat > /usr/local/libexec/awg-panel-rust/awg <<'EOF'
#!/bin/sh
case "$*" in
    --version) echo 'amneziawg-tools staging mock' ;;
    'show awg0 listen-port') echo '42511' ;;
    'show awg0 dump') exit 0 ;;
    'show interfaces') echo 'awg0' ;;
    *) exit 0 ;;
esac
EOF
cat > /usr/local/libexec/awg-panel-rust/hysteria <<'EOF'
#!/bin/sh
if [ "${1:-}" = version ]; then
    echo 'Version: 2.13.0-staging'
fi
exit 0
EOF
cat > /usr/local/libexec/awg-panel-rust/fail2ban-client <<'EOF'
#!/bin/sh
case "${1:-}" in
    ping) echo pong ;;
    status)
        if [ "$#" -eq 1 ]; then
            printf 'Status\n|- Number of jail: 1\n`- Jail list: sshd\n'
        else
            printf 'Status for the jail: sshd\n|- Filter\n|  |- Currently failed: 0\n|  `- Total failed: 0\n`- Actions\n   |- Currently banned: 0\n   |- Total banned: 0\n   `- Banned IP list:\n'
        fi
        ;;
    set) echo 1 ;;
    *) exit 0 ;;
esac
EOF
chmod 0755 /usr/local/libexec/awg-panel-rust/*
chown root:root /usr/local/libexec/awg-panel-rust/*

python3 - "$PROFILE_SOURCE" "$PROFILE" /etc/awg-panel-rust/components.json <<'PY'
import json
import os
import sys

source, profile, destination = sys.argv[1:]
manifest = json.load(open(source, encoding="utf-8"))
payload = {
    "schema_version": manifest["schema_version"],
    "profile": profile,
    "components": manifest["profiles"][profile],
    "optional_components": manifest.get("optional_components", {}).get(profile, []),
}
with open(destination, "w", encoding="utf-8") as output:
    json.dump(payload, output, ensure_ascii=False, indent=2)
    output.write("\n")
os.chmod(destination, 0o644)
PY
chown root:root /etc/awg-panel-rust/components.json

install -o root -g root -m 0644 "$ROOT/host-agent/awg-panel-agent-rust.service" /etc/systemd/system/awg-panel-agent-rust.service
install -o root -g root -m 0644 "$ROOT/deploy/awg-panel-rust.service" /etc/systemd/system/awg-panel-rust.service
systemd-analyze verify /etc/systemd/system/awg-panel-agent-rust.service /etc/systemd/system/awg-panel-rust.service

if ! systemctl is-active --quiet awg-panel-rust.service && ss -ltn 2>/dev/null | grep -qE '127\.0\.0\.1:44091[[:space:]]'; then
    echo "Loopback port 44091 is already occupied" >&2
    exit 1
fi

systemctl daemon-reload
systemctl enable awg-panel-agent-rust.service awg-panel-rust.service
if systemctl is-active --quiet awg-panel-agent-rust.service; then
    systemctl restart awg-panel-agent-rust.service
else
    systemctl start awg-panel-agent-rust.service
fi
if systemctl is-active --quiet awg-panel-rust.service; then
    systemctl restart awg-panel-rust.service
else
    systemctl start awg-panel-rust.service
fi

READY=0
for _ in $(seq 1 40); do
    if curl --silent --show-error --fail --max-time 2 http://127.0.0.1:44091/healthz >/dev/null; then
        READY=1
        break
    fi
    sleep 0.5
done
if ((READY == 0)); then
    systemctl --no-pager --full status awg-panel-agent-rust.service awg-panel-rust.service || true
    journalctl -u awg-panel-agent-rust.service -u awg-panel-rust.service -n 80 --no-pager || true
    echo "Rust staging panel failed its /healthz check; Python services were not changed." >&2
    exit 1
fi

SOCKET_META="$(stat -c '%U:%G %a' /run/awg-panel-rust/agent.sock)"
[[ "$SOCKET_META" == "root:awg-panel-rust 660" ]] || {
    echo "Unexpected Rust agent socket ownership/mode: $SOCKET_META" >&2
    exit 1
}

if grep -q '^ADMIN_PASSWORD=' /etc/awg-panel-rust/panel.env; then
    sed -i '/^ADMIN_PASSWORD=/d' /etc/awg-panel-rust/panel.env
    chmod 0600 /etc/awg-panel-rust/panel.env
    systemctl restart awg-panel-rust.service
fi

echo "Rust staging installation is healthy."
echo "Panel: http://127.0.0.1:44091/ (SSH tunnel required; loopback only)"
echo "Socket: /run/awg-panel-rust/agent.sock ($SOCKET_META)"
echo "Database: /var/lib/awg-panel-rust/panel.sqlite3"
echo "Profile: $PROFILE"
echo "Python panel and its services were left running."
