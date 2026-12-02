#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TEMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TEMP_DIR"' EXIT

CLIENT_KEY="LeezOkX5ZDoMj4rl9My/osXJZRLvoihZAfLerFiyhy8="
INTERFACE_CONFIG="$TEMP_DIR/awg0.conf"
PEERS_DIR="$TEMP_DIR/peers"

cat > "$INTERFACE_CONFIG" <<EOF
[Interface]
Address = 10.66.0.1/24
PrivateKey = server-private
ListenPort = 1234
# panel-peer:${CLIENT_KEY}:cli-peer
[Peer]
PublicKey = ${CLIENT_KEY}
AllowedIPs = 10.66.0.2/32
EOF

INTERFACE_CONFIG="$INTERFACE_CONFIG" PEERS_DIR="$PEERS_DIR" \
    cargo run --quiet --manifest-path "$ROOT_DIR/Cargo.toml" -p host-agent -- --migrate

test -f "$PEERS_DIR/cli-peer.conf"
if grep -q 'panel-peer:' "$INTERFACE_CONFIG"; then
    echo "legacy block was not removed from interface config" >&2
    exit 1
fi
BACKUP="$(find "$TEMP_DIR" -maxdepth 1 -name 'awg0.conf.bak.*' -print -quit)"
test -n "$BACKUP"
grep -q 'panel-peer:' "$BACKUP"

FAKE_AWG="$TEMP_DIR/fake-awg"
CALL_LOG="$TEMP_DIR/awg-calls.log"
cat > "$FAKE_AWG" <<EOF
#!/usr/bin/env bash
printf '%s\\n' "\$*" >> "$CALL_LOG"
case "\$*" in
    "show awg0 dump") exit 0 ;;
    "addconf awg0 "*) exit 0 ;;
    *) echo "unexpected command: \$*" >&2; exit 1 ;;
esac
EOF
chmod 700 "$FAKE_AWG"

INTERFACE_CONFIG="$INTERFACE_CONFIG" PEERS_DIR="$PEERS_DIR" AWG_BIN="$FAKE_AWG" \
    cargo run --quiet --manifest-path "$ROOT_DIR/Cargo.toml" -p host-agent -- --apply

grep -q '^show awg0 dump$' "$CALL_LOG"
grep -q '^addconf awg0 ' "$CALL_LOG"
echo "Rust --migrate/--apply CLI integration: OK"
