#!/usr/bin/env bash
set -Eeuo pipefail

# Production native installer for the Rust panel/host-agent.
# Upstream engines are provisioned by bootstrap.sh; this script never downloads,
# replaces, or restarts AmneziaWG, Hysteria2, Telemt, Docker, or Python services.

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PROFILE="${AWG_PANEL_PROFILE:-full}"
readonly PANEL_BIND=0.0.0.0
PANEL_PORT="${PANEL_PORT:-5000}"
ADMIN_LOGIN="${ADMIN_LOGIN:-admin}"
ADMIN_PASSWORD_FILE="${ADMIN_PASSWORD_FILE:-}"
INTERFACE="${INTERFACE:-awg0}"
DEFER_PROFILE_ENGINES=0
DATA_DIR=/var/lib/awg-panel
ETC_DIR=/etc/awg-panel
LOG_DIR=/var/log/awg-panel
BACKUP_DIR=/var/backups/awg-panel
SOCKET=/run/awg-panel/agent.sock

usage() {
    cat <<'EOF'
Usage: sudo ./install-rust-production.sh [--profile full] [--admin-password-file PATH] [--defer-profile-engines]

Installs the production Rust panel and privileged host-agent as native systemd
services. VPN engines are provisioned separately by bootstrap.sh.
Only the full profile is currently accepted: the Rust UI has not yet implemented
feature-aware hiding/guarding for the reduced profiles. The bootstrap orchestrator
may pass --defer-profile-engines while it provisions Hysteria2 and Telemt after
the panel is started (Hysteria2 authentication depends on the panel endpoint).

Environment: PANEL_PORT (default 5000; public listener is fixed to 0.0.0.0),
ADMIN_LOGIN (default admin), ADMIN_PASSWORD_FILE (required for a fresh database).
EOF
}

while (($#)); do
    case "$1" in
        --profile) [[ $# -ge 2 ]] || { usage >&2; exit 2; }; PROFILE="$2"; shift 2 ;;
        --admin-password-file) [[ $# -ge 2 ]] || { usage >&2; exit 2; }; ADMIN_PASSWORD_FILE="$2"; shift 2 ;;
        --defer-profile-engines) DEFER_PROFILE_ENGINES=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

fail() { echo "ERROR: $*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || fail "run as root"
[[ "$PROFILE" == full ]] || fail "profile '$PROFILE' is not production-supported yet; only full is safe until UI feature gating is implemented"
[[ "$PANEL_BIND" == 0.0.0.0 ]] || fail "the production panel must listen on 0.0.0.0 for direct public-IP access"
[[ "$PANEL_PORT" =~ ^[0-9]+$ ]] && (( PANEL_PORT >= 1 && PANEL_PORT <= 65535 )) || fail "invalid PANEL_PORT"
[[ "$ADMIN_LOGIN" =~ ^[A-Za-z0-9_.@+-]{1,64}$ ]] || fail "ADMIN_LOGIN contains unsupported characters"
[[ "$INTERFACE" =~ ^[A-Za-z0-9_-]{1,15}$ ]] || fail "INTERFACE must be a valid Linux interface name"

[[ -f /etc/os-release ]] || fail "cannot identify operating system"
# shellcheck disable=SC1091
. /etc/os-release
[[ ${ID:-} == ubuntu && ${VERSION_ID:-} == 24.04 ]] || fail "Ubuntu 24.04 required by the current release binary baseline"
[[ "$(dpkg --print-architecture)" == amd64 ]] || fail "amd64 required"
for cmd in install systemctl systemd-analyze systemd-tmpfiles curl openssl getent groupadd useradd usermod id stat ss jq awk grep cut mktemp chown chmod mv seq readelf ldd getconf dpkg sed sort; do
    command -v "$cmd" >/dev/null 2>&1 || fail "required command missing: $cmd"
done
AGENT_SOURCE="$ROOT/target/release/host-agent"
PANEL_SOURCE="$ROOT/target/release/panel-web"
PROFILE_SOURCE="$ROOT/config/profiles.json"
[[ -x "$AGENT_SOURCE" && -x "$PANEL_SOURCE" ]] || fail "build release binaries first: cargo build --release --workspace"
[[ -s "$PROFILE_SOURCE" ]] || fail "missing config/profiles.json"
for binary in "$AGENT_SOURCE" "$PANEL_SOURCE"; do
    LDD_OUTPUT="$(ldd -r "$binary" 2>&1)" || fail "cannot inspect runtime dependencies for $binary: $LDD_OUTPUT"
    if grep -q 'not found' <<< "$LDD_OUTPUT"; then
        fail "missing runtime shared library for $binary: $(grep 'not found' <<< "$LDD_OUTPUT" | tr '\n' ' ')"
    fi
done
HOST_GLIBC="$(getconf GNU_LIBC_VERSION 2>/dev/null | awk '{print $2}')"
MAX_SUPPORTED_GLIBC=2.39
REQUIRED_GLIBC="$(for binary in "$AGENT_SOURCE" "$PANEL_SOURCE"; do
    readelf --version-info "$binary" | grep -oE 'GLIBC_[0-9]+\.[0-9]+' | sed 's/^GLIBC_//'
done | sort -Vu | tail -n1)"
[[ -n "$HOST_GLIBC" && -n "$REQUIRED_GLIBC" ]] || fail "cannot determine host/binary GLIBC requirements"
dpkg --compare-versions "$REQUIRED_GLIBC" le "$MAX_SUPPORTED_GLIBC" || \
    fail "binary requires GLIBC $REQUIRED_GLIBC; Ubuntu 24.04 production baseline supports at most $MAX_SUPPORTED_GLIBC"
dpkg --compare-versions "$HOST_GLIBC" ge "$REQUIRED_GLIBC" || \
    fail "host GLIBC $HOST_GLIBC is older than binary requirement $REQUIRED_GLIBC"
jq -e --arg profile "$PROFILE" \
    '.schema_version == 1 and (.profiles[$profile] == ["amneziawg", "hysteria2", "mtproto"])' \
    "$PROFILE_SOURCE" >/dev/null || fail "profile manifest is invalid or unsupported by the current Rust UI"

# Fail closed when a component required by the selected profile is absent. The
# deferred mode is reserved for bootstrap.sh: it starts the panel before
# Hysteria2 because the engine's auth endpoint is served by the panel itself.
# No mock wrappers are created and upstream files are never replaced here.
required_components="$(jq -r --arg profile "$PROFILE" '.profiles[$profile][]' "$PROFILE_SOURCE")"
while IFS= read -r component; do
    [[ -n "$component" ]] || continue
    case "$component" in
        amneziawg)
            [[ -x /usr/bin/awg ]] || fail "AmneziaWG tools are missing (/usr/bin/awg)"
            [[ -s "/etc/amnezia/amneziawg/${INTERFACE}.conf" ]] || fail "AmneziaWG config is missing (/etc/amnezia/amneziawg/${INTERFACE}.conf)"
            systemctl is-active --quiet "awg-quick@${INTERFACE}.service" || fail "AmneziaWG service awg-quick@${INTERFACE}.service is not active"
            ;;
        hysteria2)
            if (( DEFER_PROFILE_ENGINES == 0 )); then
                [[ -x /usr/local/bin/hysteria ]] || fail "Hysteria2 binary is missing (/usr/local/bin/hysteria)"
                [[ -s /etc/hysteria/config.yaml && -s /etc/hysteria/tls.crt && -s /etc/hysteria/tls.key ]] || fail "Hysteria2 config, certificate or private key is missing"
                systemctl is-active --quiet hysteria-server.service || fail "Hysteria2 service is not active"
            fi
            ;;
        mtproto)
            if (( DEFER_PROFILE_ENGINES == 0 )); then
                [[ -x /bin/telemt ]] || fail "Telemt binary is missing (/bin/telemt)"
                [[ -s /etc/telemt/telemt.toml ]] || fail "Telemt config is missing (/etc/telemt/telemt.toml)"
                systemctl is-active --quiet telemt.service || fail "Telemt service is not active"
            fi
            ;;
        *) fail "unknown component '$component' in profile '$PROFILE'" ;;
    esac
done <<< "$required_components"

# Do not silently replace the legacy Python host-agent on an already deployed
# node. A clean reinstall has no such unit; reruns of this native installer are
# allowed only when the existing unit is already the Rust production unit.
AGENT_UNIT=/etc/systemd/system/awg-panel-agent.service
if [[ -f "$AGENT_UNIT" ]] && ! grep -q '^ExecStart=/usr/local/bin/host-agent --serve$' "$AGENT_UNIT"; then
    fail "$AGENT_UNIT belongs to another implementation; refusing an implicit Python→Rust cutover"
fi
PANEL_UNIT=/etc/systemd/system/awg-panel.service
if [[ -f "$PANEL_UNIT" ]] && ! grep -q '^ExecStart=/usr/local/bin/panel-web$' "$PANEL_UNIT"; then
    fail "$PANEL_UNIT belongs to another implementation; refusing to replace an existing panel service"
fi
BACKUP_UNIT=/etc/systemd/system/awg-panel-backup.service
if [[ -f "$BACKUP_UNIT" ]] && ! grep -q '^ExecStart=/usr/local/bin/host-agent --backup$' "$BACKUP_UNIT"; then
    fail "$BACKUP_UNIT belongs to another implementation; refusing to replace an existing backup service"
fi
PEERS_UNIT=/etc/systemd/system/awg-panel-peers.service
if [[ -f "$PEERS_UNIT" ]] && ! grep -q '^ExecStart=/usr/local/bin/host-agent --apply$' "$PEERS_UNIT"; then
    fail "$PEERS_UNIT belongs to another implementation; refusing to replace an existing peer-apply service"
fi
if [[ -f /opt/awg-panel/data/panel.sqlite3 && ! -e "$DATA_DIR/panel.sqlite3" ]]; then
    fail "legacy Python database exists at /opt/awg-panel/data/panel.sqlite3; explicit migration/restore is required"
fi

if ss -ltnH "sport = :$PANEL_PORT" | grep -q .; then
    panel_pid="$(systemctl show -p MainPID --value awg-panel.service 2>/dev/null || true)"
    [[ "$panel_pid" =~ ^[1-9][0-9]*$ ]] || fail "TCP port $PANEL_PORT is occupied but awg-panel.service has no active MainPID"
    ss -ltnpH "sport = :$PANEL_PORT" | grep -Fq "pid=$panel_pid," ||
        fail "TCP port $PANEL_PORT is occupied by a process other than awg-panel.service (PID $panel_pid)"
fi

if [[ ! -e "$DATA_DIR/panel.sqlite3" && -z "$ADMIN_PASSWORD_FILE" ]]; then
    fail "fresh install requires --admin-password-file (password must not be passed on argv)"
fi
if [[ ! -e "$DATA_DIR/panel.sqlite3" ]]; then
    [[ -f "$ADMIN_PASSWORD_FILE" && -s "$ADMIN_PASSWORD_FILE" ]] || fail "admin password file is missing or empty"
    ADMIN_PASSWORD="$(<"$ADMIN_PASSWORD_FILE")"
    [[ "$ADMIN_PASSWORD" =~ ^[A-Za-z0-9_./+=-]{16,256}$ ]] || fail "initial password must be 16-256 safe ASCII characters"
else
    ADMIN_PASSWORD=""
fi

if ! getent group awg-panel >/dev/null; then groupadd --system awg-panel; fi
if ! id awg-panel >/dev/null 2>&1; then
    useradd --system --gid awg-panel --home-dir "$DATA_DIR" --shell /usr/sbin/nologin awg-panel
else
    usermod --gid awg-panel --home "$DATA_DIR" --shell /usr/sbin/nologin awg-panel
fi
SOCKET_GID="$(getent group awg-panel | cut -d: -f3)"

install -d -o awg-panel -g awg-panel -m 0750 "$DATA_DIR" "$LOG_DIR"
install -d -o root -g root -m 0700 "$ETC_DIR" "$BACKUP_DIR"
install -d -o root -g root -m 0700 /etc/hysteria
install -d -o root -g root -m 0755 /usr/local/bin
install -o root -g root -m 0755 "$AGENT_SOURCE" /usr/local/bin/host-agent
install -o root -g root -m 0755 "$PANEL_SOURCE" /usr/local/bin/panel-web

if [[ ! -e "$ETC_DIR/agent.conf" ]]; then
    install -o root -g root -m 0600 "$ROOT/host-agent/agent.conf.example" "$ETC_DIR/agent.conf"
fi
set_conf() {
    local key="$1" value="$2" file="$ETC_DIR/agent.conf" tmp
    tmp="$(mktemp "$ETC_DIR/.agent.conf.XXXXXX")"
    awk -v key="$key" -v value="$value" '
        BEGIN { found=0 }
        index($0, key "=") == 1 { if (!found) print key "=" value; found=1; next }
        { print }
        END { if (!found) print key "=" value }
    ' "$file" > "$tmp"
    chown root:root "$tmp"; chmod 0600 "$tmp"; mv -f "$tmp" "$file"
}
set_conf SOCKET_PATH "$SOCKET"
set_conf SOCKET_GROUP "$SOCKET_GID"
set_conf BACKUP_SOURCE_DB "$DATA_DIR/panel.sqlite3"
set_conf BACKUP_DIR "$BACKUP_DIR"
set_conf BACKUP_KEY_FILE "$ETC_DIR/backup.key"
set_conf PANEL_ENV "$ETC_DIR/panel.env"
set_conf INTERFACE "$INTERFACE"
set_conf INTERFACE_CONFIG "/etc/amnezia/amneziawg/${INTERFACE}.conf"
set_conf PEERS_DIR /etc/amnezia/amneziawg/panel-peers
set_conf AWG_BIN /usr/bin/awg
set_conf HYSTERIA_CONFIG /etc/hysteria/config.yaml
set_conf HYSTERIA_CERT /etc/hysteria/tls.crt
set_conf HYSTERIA_KEY /etc/hysteria/tls.key
set_conf HYSTERIA_SERVICE hysteria-server
set_conf HYSTERIA_BIN /usr/local/bin/hysteria
set_conf TELEMT_CONFIG /etc/telemt/telemt.toml
set_conf MTPROXYL_CONFIG /etc/mtproxyl-zapret2/mtproto.conf
set_conf MTPROXYL_SYSCTL /etc/sysctl.d/99-mtproxyl-zapret2.conf
set_conf MTPROTO_SERVICE telemt
set_conf OPENSSL_BIN /usr/bin/openssl
set_conf SYSTEMCTL_BIN /usr/bin/systemctl

if [[ ! -e "$ETC_DIR/backup.key" ]]; then
    umask 077
    openssl rand -hex 32 > "$ETC_DIR/backup.key"
fi
chown root:root "$ETC_DIR/backup.key"; chmod 0600 "$ETC_DIR/backup.key"

if [[ ! -e "$ETC_DIR/panel.env" ]]; then
    SESSION_SECRET="$(openssl rand -hex 32)"
    {
        printf 'SESSION_SECRET=%s\n' "$SESSION_SECRET"
        printf 'ADMIN_LOGIN=%s\n' "$ADMIN_LOGIN"
        [[ -z "$ADMIN_PASSWORD" ]] || printf 'ADMIN_PASSWORD=%s\n' "$ADMIN_PASSWORD"
    } > "$ETC_DIR/panel.env"
fi
set_panel_env() {
    local key="$1" value="$2" file="$ETC_DIR/panel.env" tmp
    tmp="$(mktemp "$ETC_DIR/.panel.env.XXXXXX")"
    awk -v key="$key" -v value="$value" '
        BEGIN { found=0 }
        index($0, key "=") == 1 { if (!found) print key "=" value; found=1; next }
        { print }
        END { if (!found) print key "=" value }
    ' "$file" > "$tmp"
    chown root:root "$tmp"; chmod 0600 "$tmp"; mv -f "$tmp" "$file"
}
if ! grep -q '^SESSION_SECRET=' "$ETC_DIR/panel.env"; then
    set_panel_env SESSION_SECRET "$(openssl rand -hex 32)"
fi
set_panel_env ADMIN_LOGIN "$ADMIN_LOGIN"
set_panel_env PANEL_BIND "$PANEL_BIND"
set_panel_env PANEL_PORT "$PANEL_PORT"
if [[ ! -e "$DATA_DIR/panel.sqlite3" ]] && ! grep -q '^ADMIN_PASSWORD=' "$ETC_DIR/panel.env"; then
    set_panel_env ADMIN_PASSWORD "$ADMIN_PASSWORD"
fi
chown root:root "$ETC_DIR/panel.env"; chmod 0600 "$ETC_DIR/panel.env"

manifest_tmp="$(mktemp "$ETC_DIR/.components.XXXXXX")"
jq --arg profile "$PROFILE" \
    '{schema_version, profile: $profile, components: .profiles[$profile], optional_components: (.optional_components[$profile] // [])}' \
    "$PROFILE_SOURCE" > "$manifest_tmp"
chown root:root "$manifest_tmp"; chmod 0644 "$manifest_tmp"
mv -f "$manifest_tmp" "$ETC_DIR/components.json"

install -o root -g root -m 0644 "$ROOT/host-agent/awg-panel-agent.service" /etc/systemd/system/awg-panel-agent.service
peer_unit_tmp="$(mktemp)"
sed "s/awg0/${INTERFACE}/g" "$ROOT/host-agent/awg-panel-peers-rust.service" > "$peer_unit_tmp"
install -o root -g root -m 0644 "$peer_unit_tmp" /etc/systemd/system/awg-panel-peers.service
rm -f "$peer_unit_tmp"
install -o root -g root -m 0644 "$ROOT/deploy/awg-panel.service" /etc/systemd/system/awg-panel.service
install -o root -g root -m 0644 "$ROOT/host-agent/awg-panel-backup-rust.service" /etc/systemd/system/awg-panel-backup.service
install -o root -g root -m 0644 "$ROOT/host-agent/awg-panel-backup-rust.timer" /etc/systemd/system/awg-panel-backup.timer
systemd-analyze verify /etc/systemd/system/awg-panel-agent.service /etc/systemd/system/awg-panel-peers.service /etc/systemd/system/awg-panel.service /etc/systemd/system/awg-panel-backup.service /etc/systemd/system/awg-panel-backup.timer

systemctl daemon-reload
systemctl enable --now awg-panel-agent.service
systemctl restart awg-panel-agent.service
systemctl enable --now awg-panel-peers.service
systemctl enable --now awg-panel-backup.timer
systemctl enable --now awg-panel.service
systemctl restart awg-panel.service

ready=0
for _ in $(seq 1 40); do
    if curl --silent --fail --max-time 2 "http://127.0.0.1:${PANEL_PORT}/healthz" >/dev/null; then ready=1; break; fi
    sleep 0.5
done
if (( ready == 0 )); then
    systemctl --no-pager --full status awg-panel-agent.service awg-panel.service || true
    journalctl -u awg-panel-agent.service -u awg-panel.service -n 80 --no-pager || true
    fail "Rust panel failed /healthz; no Python/Docker services were modified"
fi

SOCKET_META="$(stat -c '%U:%G %a' "$SOCKET")"
[[ "$SOCKET_META" == "root:awg-panel 660" ]] || fail "unexpected agent socket metadata: $SOCKET_META"
if grep -q '^ADMIN_PASSWORD=' "$ETC_DIR/panel.env"; then
    tmp="$(mktemp "$ETC_DIR/.panel.env.XXXXXX")"
    grep -v '^ADMIN_PASSWORD=' "$ETC_DIR/panel.env" > "$tmp"
    chown root:root "$tmp"; chmod 0600 "$tmp"; mv -f "$tmp" "$ETC_DIR/panel.env"
    systemctl restart awg-panel.service
fi

echo "Rust production panel installed and healthy."
echo "Panel listener: ${PANEL_BIND}:${PANEL_PORT} (use the VPS public IP in a browser)"
echo "Agent socket: $SOCKET ($SOCKET_META)"
echo "Database: $DATA_DIR/panel.sqlite3"
echo "Profile: $PROFILE"
echo "Backup key: $ETC_DIR/backup.key — copy it securely off-node; archives cannot be restored without it."
echo "No upstream engine, Docker, Python service, firewall, or SSH setting was changed by this installer."
