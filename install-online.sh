#!/usr/bin/env bash
set -Eeuo pipefail

# One-command installer for a clean Ubuntu 24.04 amd64 VPS.
readonly REPOSITORY="dimmaust/panel_awg_hysteria2"
readonly ARCHIVE_NAME="awg-panel-deployment-source.tar.gz"
readonly RELEASE_BASE="https://github.com/${REPOSITORY}/releases/latest/download"
readonly INSTALL_DIR="/opt/awg-panel-src"

fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

[[ ${EUID:-$(id -u)} -eq 0 ]] || fail "run with sudo: curl -fsSL https://raw.githubusercontent.com/${REPOSITORY}/main/install-online.sh | sudo bash"
[[ -r /etc/os-release ]] || fail "cannot identify operating system"
# shellcheck disable=SC1091
. /etc/os-release
[[ ${ID:-} == ubuntu && ${VERSION_ID:-} == 24.04 ]] || fail "Ubuntu 24.04 is required; found ${PRETTY_NAME:-unknown}"
[[ $(dpkg --print-architecture) == amd64 ]] || fail "amd64 is required"

for command_name in curl sha256sum tar python3 awk install; do
    command -v "$command_name" >/dev/null 2>&1 || fail "required command is missing: $command_name"
done
[[ -r /dev/tty ]] || fail "an interactive terminal is required for the panel-port and operator-IP prompts; run this command from an SSH terminal"

# The public endpoint is intentionally a direct IP:port listener. Ask for a
# fixed port or choose one with a cryptographically secure random generator.
# Probe the actual IPv4 wildcard bind before passing the value to systemd.
printf '\nPublic panel endpoint configuration\n'
printf 'Enter a TCP port (1024-65535), or press Enter / type r for a random free port.\n'
read -r -p 'Panel TCP port: ' requested_port </dev/tty
if [[ -z "$requested_port" || "$requested_port" =~ ^[Rr]$ ]]; then
    PANEL_PORT=$(python3 - <<'PY'
import secrets
import socket

reserved = {22, 80, 443, 42511, 43522, 9091, 9999}
for _ in range(512):
    port = secrets.randbelow(65535 - 20000 + 1) + 20000
    if port in reserved:
        continue
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("0.0.0.0", port))
    except OSError:
        continue
    print(port)
    break
else:
    raise SystemExit("could not find a free TCP port in the random selection range")
PY
) || fail "could not select a free random panel port"
else
    [[ "$requested_port" =~ ^[0-9]{1,5}$ ]] || fail "panel port must be a number from 1024 to 65535"
    (( 10#$requested_port >= 1024 && 10#$requested_port <= 65535 )) || fail "panel port must be between 1024 and 65535"
    PANEL_PORT=$((10#$requested_port))
    python3 - "$PANEL_PORT" <<'PY'
import socket
import sys

port = int(sys.argv[1])
reserved = {22, 80, 443, 43522, 9091, 9999}
if port in reserved:
    raise SystemExit(f"TCP port {port} is reserved by SSH/web/MTProto/API services")
try:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("0.0.0.0", port))
except OSError as error:
    raise SystemExit(f"TCP port {port} is not available: {error}")
PY
fi
printf 'Selected panel port: %s/tcp\n' "$PANEL_PORT"

# This entrypoint is deliberately for a fresh VPS only. Never overlay an
# existing native or legacy installation, database, service, or configuration.
for path in \
    "$INSTALL_DIR" /etc/awg-panel/agent.conf /var/lib/awg-panel/panel.sqlite3 \
    /etc/systemd/system/awg-panel.service /etc/systemd/system/awg-panel-agent.service \
    /opt/awg-panel/data/panel.sqlite3; do
    [[ ! -e "$path" ]] || fail "existing installation state found at $path; refusing an in-place install"
done

work_dir=$(mktemp -d /var/tmp/awg-panel-online.XXXXXX)
chmod 0700 "$work_dir"
trap 'rm -rf -- "$work_dir"' EXIT
archive="$work_dir/$ARCHIVE_NAME"
checksum="$archive.sha256"

printf 'Downloading the latest verified AWG Console deployment bundle...\n'
curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
    --retry 3 --retry-delay 2 --max-time 300 \
    -o "$archive" "$RELEASE_BASE/$ARCHIVE_NAME"
curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
    --retry 3 --retry-delay 2 --max-time 60 \
    -o "$checksum" "$RELEASE_BASE/$ARCHIVE_NAME.sha256"

awk -v expected="$ARCHIVE_NAME" \
    'NF != 2 || length($1) != 64 || $1 ~ /[^[:xdigit:]]/ || $2 != expected { bad=1 } END { exit bad }' \
    "$checksum" || fail "release checksum file has an invalid format"
(cd "$work_dir" && sha256sum --check --status "$ARCHIVE_NAME.sha256") ||
    fail "deployment bundle SHA-256 verification failed"

# Inspect every member before extraction. The packaging pipeline emits only
# root-owned regular files/directories with no writable group/world bits.
python3 - "$archive" <<'PY'
import sys
import tarfile

required = {
    "bootstrap.sh",
    "install-rust-production.sh",
    "dist/awg-panel-rust-amd64.tar.gz",
    "dist/awg-panel-rust-amd64.tar.gz.sha256",
}
seen = set()
with tarfile.open(sys.argv[1], "r:gz") as bundle:
    for member in bundle.getmembers():
        name = member.name.removeprefix("./").rstrip("/")
        if not name or name == ".":
            continue
        parts = name.split("/")
        if name.startswith("/") or any(part in ("", ".", "..") for part in parts):
            raise SystemExit(f"unsafe archive path: {member.name!r}")
        if not (member.isfile() or member.isdir()):
            raise SystemExit(f"links and special files are forbidden: {member.name!r}")
        if member.uid != 0 or member.gid != 0:
            raise SystemExit(f"archive member is not root-owned: {member.name!r}")
        if member.mode & 0o022:
            raise SystemExit(f"archive member is group/world writable: {member.name!r}")
        seen.add(name)
missing = required - seen
if missing:
    raise SystemExit("deployment bundle is incomplete: " + ", ".join(sorted(missing)))
PY

install -d -o root -g root -m 0755 "$INSTALL_DIR"
tar --no-same-owner --no-same-permissions -xzf "$archive" -C "$INSTALL_DIR"
[[ -f "$INSTALL_DIR/bootstrap.sh" && -x "$INSTALL_DIR/bootstrap.sh" ]] ||
    fail "bootstrap.sh is missing or not executable after extraction"

embedded="$INSTALL_DIR/dist/awg-panel-rust-amd64.tar.gz"
[[ -f "$embedded" && -f "$embedded.sha256" ]] || fail "verified Rust release archive is missing"
awk -v expected="$(basename "$embedded")" \
    'NF != 2 || length($1) != 64 || $1 ~ /[^[:xdigit:]]/ || $2 != expected { bad=1 } END { exit bad }' \
    "$embedded.sha256" || fail "embedded Rust checksum file has an invalid format"
(cd "$(dirname "$embedded")" && sha256sum --check --status "$(basename "$embedded").sha256") ||
    fail "embedded Rust release SHA-256 verification failed"

# The inner release archive is extracted by the privileged bootstrap. Require
# exactly the three expected root-owned regular files before handing it over.
python3 - "$embedded" <<'PY'
import sys
import tarfile

required = {"host-agent", "panel-web", "SHA256SUMS"}
with tarfile.open(sys.argv[1], "r:gz") as bundle:
    members = bundle.getmembers()
    names = {member.name for member in members}
    if names != required:
        raise SystemExit(f"unexpected Rust release archive members: {sorted(names)}")
    for member in members:
        if not member.isfile():
            raise SystemExit(f"non-regular Rust release member: {member.name!r}")
        if member.uid != 0 or member.gid != 0:
            raise SystemExit(f"Rust release member is not root-owned: {member.name!r}")
        if member.mode & 0o022:
            raise SystemExit(f"Rust release member is group/world writable: {member.name!r}")
        if member.name in {"host-agent", "panel-web"} and member.mode & 0o111 == 0:
            raise SystemExit(f"Rust executable lacks execute bits: {member.name!r}")
PY

printf '\nBundle verified and extracted to %s. Starting native bootstrap.\n' "$INSTALL_DIR"
printf 'The bootstrap installs the full profile (AmneziaWG + Hysteria2 + MTProto), applies Ubuntu updates, and may require a reboot if the kernel changes.\n'
printf 'The web panel will listen on 0.0.0.0:%s and be reachable as http://PUBLIC_IP:%s/login.\n' "$PANEL_PORT" "$PANEL_PORT"
printf 'The bootstrap asks for the permanent operator IP and optional additional IPs before installing packages.\n'
printf 'WARNING: this direct HTTP endpoint has no TLS; login credentials and session cookies are not encrypted in transit.\n\n'

PANEL_BIND=0.0.0.0 PANEL_PORT="$PANEL_PORT" AWG_PANEL_RELEASE_ARCHIVE="$embedded" \
    OPERATOR_STATIC_IP="${OPERATOR_STATIC_IP:-}" OPERATOR_EXTRA_IPS="${OPERATOR_EXTRA_IPS:-}" \
    bash "$INSTALL_DIR/bootstrap.sh" "$@" </dev/tty

printf '\nInstallation command completed. Source and verified binaries remain in %s.\n' "$INSTALL_DIR"
