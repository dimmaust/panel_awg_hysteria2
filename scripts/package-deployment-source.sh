#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
RELEASE_ARCHIVE="${AWG_PANEL_RELEASE_ARCHIVE:-$ROOT/dist/awg-panel-rust-amd64.tar.gz}"
OUTPUT="${1:-${AWG_PANEL_DEPLOYMENT_OUTPUT:-$ROOT/dist/awg-panel-deployment-source.tar.gz}}"

fail() { echo "ERROR: $*" >&2; exit 1; }

command -v tar >/dev/null 2>&1 || fail "tar is required"
command -v sha256sum >/dev/null 2>&1 || fail "sha256sum is required"
command -v realpath >/dev/null 2>&1 || fail "realpath is required"
command -v python3 >/dev/null 2>&1 || fail "python3 is required to verify archive file modes"

[[ -f "$RELEASE_ARCHIVE" && ! -L "$RELEASE_ARCHIVE" ]] ||
    fail "release archive is missing or not a regular file: $RELEASE_ARCHIVE"
[[ -f "$RELEASE_ARCHIVE.sha256" && ! -L "$RELEASE_ARCHIVE.sha256" ]] ||
    fail "release SHA-256 sidecar is missing or not a regular file"
awk -v expected="$(basename -- "$RELEASE_ARCHIVE")" \
    'NF != 2 || length($1) != 64 || $1 ~ /[^[:xdigit:]]/ || $2 != expected { bad=1 } END { exit bad }' \
    "$RELEASE_ARCHIVE.sha256" || fail "release SHA-256 sidecar has an invalid path or format"
(
    cd -- "$(dirname -- "$RELEASE_ARCHIVE")"
    sha256sum --check --status "$(basename -- "$RELEASE_ARCHIVE").sha256"
) || fail "release archive SHA-256 verification failed"

release_entries="$(tar -tzf "$RELEASE_ARCHIVE" | sed 's#^\./##' | LC_ALL=C sort)"
expected_entries=$'SHA256SUMS\nhost-agent\npanel-web'
[[ "$release_entries" == "$expected_entries" ]] ||
    fail "release archive must contain exactly SHA256SUMS, host-agent and panel-web"
tar -tvzf "$RELEASE_ARCHIVE" | awk 'substr($0, 1, 1) != "-" { bad=1 } END { exit bad }' ||
    fail "release archive must contain regular files only"

output_abs="$(realpath -m -- "$OUTPUT")"
release_abs="$(realpath -m -- "$RELEASE_ARCHIVE")"
release_sidecar_abs="$(realpath -m -- "$RELEASE_ARCHIVE.sha256")"
[[ "$output_abs" != "$release_abs" && "$output_abs" != "$release_sidecar_abs" ]] ||
    fail "deployment output path collides with release archive or its checksum sidecar"
root_abs="$(realpath -m -- "$ROOT")"
case "$output_abs" in
    "$root_abs"/*) output_rel="${output_abs#"$root_abs"/}" ;;
    *) output_rel="" ;;
esac
output_sidecar_abs="$output_abs.sha256"
[[ "$output_sidecar_abs" != "$release_abs" && "$output_sidecar_abs" != "$release_sidecar_abs" ]] ||
    fail "deployment output checksum path collides with release archive or its checksum sidecar"
case "$output_sidecar_abs" in
    "$root_abs"/*) sidecar_rel="${output_sidecar_abs#"$root_abs"/}" ;;
    *) sidecar_rel="" ;;
esac

work_dir="$(mktemp -d)"
trap 'rm -rf -- "$work_dir"' EXIT
stage="$work_dir/source"
mkdir -p "$stage"

# Snapshot the live working tree, not Git's index/HEAD: untracked Rust sources,
# docs and scripts are part of the deployable source bundle.
exclude_args=(
    --exclude='./.git' --exclude='./.git/**'
    --exclude='./.tmp-diff' --exclude='./.tmp-diff/**'
    --exclude='./.pytest-tmp' --exclude='./.pytest-tmp/**' --exclude='*/.pytest-tmp' --exclude='*/.pytest-tmp/**'
    --exclude='./target' --exclude='./target/**' --exclude='*/target' --exclude='*/target/**'
    --exclude='*/__pycache__' --exclude='*/.pytest_cache' --exclude='*/.mypy_cache'
    --exclude='*/.ruff_cache' --exclude='*/.cache' --exclude='*/.tox'
    --exclude='*/.venv' --exclude='*/venv' --exclude='*/env'
    --exclude='*/node_modules' --exclude='*/.next'
    --exclude='./dist' --exclude='./dist/**'
    --exclude='.env' --exclude='.env.*' --exclude='*/.env' --exclude='*/.env.*'
    --exclude='*.db' --exclude='*.db-*' --exclude='*.db-wal' --exclude='*.db-shm'
    --exclude='*.sqlite' --exclude='*.sqlite-*' --exclude='*.sqlite-wal' --exclude='*.sqlite-shm'
    --exclude='*.sqlite3' --exclude='*.sqlite3-*' --exclude='*.sqlite3-wal' --exclude='*.sqlite3-shm'
    --exclude='*.sqlitedb' --exclude='*.sqlitedb-*'
    --exclude='*.sql' --exclude='*.dump' --exclude='*.bak' --exclude='*.backup' --exclude='*.old'
    --exclude='*.zip' --exclude='*.7z' --exclude='*.rar' --exclude='*.tar' --exclude='*.tgz' --exclude='*.tar.gz'
    --exclude='*.log' --exclude='*.log.*' --exclude='*/logs' --exclude='*/logs/**'
    --exclude='*.enc' --exclude='*.gpg' --exclude='*.age' --exclude='*.aes' --exclude='*.crypt'
    --exclude='*.key' --exclude='*.pem' --exclude='*.p12' --exclude='*.pfx'
    --exclude='*.crt' --exclude='*.cer' --exclude='*.der' --exclude='*.jks' --exclude='*.keystore' --exclude='*.p7b' --exclude='*.p7c'
    --exclude='id_rsa*' --exclude='id_ed25519*' --exclude='*private*key*'
    --exclude='*/.ssh' --exclude='*/.ssh/**'
    --exclude='*.swp' --exclude='*.swo' --exclude='*.tmp'
)
[[ -z "$output_rel" ]] || exclude_args+=("--exclude=./$output_rel" "--exclude=$output_rel")
[[ -z "$sidecar_rel" ]] || exclude_args+=("--exclude=./$sidecar_rel" "--exclude=$sidecar_rel")

tar -C "$ROOT" "${exclude_args[@]}" -cf - . | tar -C "$stage" -xf -
if [[ -f "$ROOT/.env.example" && ! -L "$ROOT/.env.example" ]]; then
    install -m 0644 "$ROOT/.env.example" "$stage/.env.example"
fi
mkdir -p "$stage/dist"
install -m 0644 "$RELEASE_ARCHIVE" "$stage/dist/$(basename -- "$RELEASE_ARCHIVE")"
install -m 0644 "$RELEASE_ARCHIVE.sha256" "$stage/dist/$(basename -- "$RELEASE_ARCHIVE").sha256"

# DrvFs may report every source file as 0777. Never preserve those host-side
# modes into a root-executed deployment tree: normalize the complete snapshot.
symlinks="$(find "$stage" -type l -printf '%p -> %l\n')"
if [[ -n "$symlinks" ]]; then
    printf '%s\n' "$symlinks" >&2
    fail "source tree contains symlinks; remove or replace them before packaging"
fi
find "$stage" -type d -exec chmod 0755 {} +
find "$stage" -type f -exec chmod 0644 {} +
for executable in bootstrap.sh install-online.sh install-rust-production.sh install.sh install-rust-staging.sh; do
    [[ ! -f "$stage/$executable" ]] || chmod 0755 "$stage/$executable"
done
find "$stage/scripts" -maxdepth 1 -type f -name '*.sh' -exec chmod 0755 {} + 2>/dev/null || true
while IFS= read -r -d '' candidate; do
    IFS= read -r first_line < "$candidate" || true
    if [[ "$first_line" == '#!'*python* ]]; then chmod 0755 "$candidate"; fi
done < <(find "$stage" -type f -print0)

required_paths=(
    bootstrap.sh
    install-online.sh
    install-rust-production.sh
    scripts/package-rust-production.sh
    scripts/package-deployment-source.sh
    rust-toolchain.toml
    Cargo.toml
    Cargo.lock
    config/profiles.json
    deploy/awg-panel.service
    host-agent/agent.conf.example
    host-agent/awg-panel-agent.service
    host-agent/awg-panel-peers-rust.service
    host-agent/awg-panel-backup-rust.service
    host-agent/awg-panel-backup-rust.timer
    host-agent/fail2ban-native/awg-panel.conf
    host-agent/fail2ban-native/awg-panel.local.example
    dist/$(basename -- "$RELEASE_ARCHIVE")
    dist/$(basename -- "$RELEASE_ARCHIVE").sha256
)
for path in "${required_paths[@]}"; do
    [[ -f "$stage/$path" ]] || fail "deployment source bundle is missing required path: $path"
done

mkdir -p "$(dirname -- "$output_abs")"
tmp_archive="$work_dir/$(basename -- "$output_abs").tmp"
tar --owner=0 --group=0 --numeric-owner -C "$stage" -czf "$tmp_archive" .

listing="$work_dir/archive.list"
tar -tzf "$tmp_archive" > "$listing"
release_member="./dist/$(basename -- "$RELEASE_ARCHIVE")"
release_sidecar_member="$release_member.sha256"
grep -Fvx -e "$release_member" -e "$release_sidecar_member" "$listing" > "$work_dir/archive.list.without-release"
for forbidden in \
    '(^|/)\.git(/|$)' '(^|/)\.tmp-diff(/|$)' '(^|/)target(/|$)' \
    '(^|/)(__pycache__|\.pytest_cache|\.pytest-tmp|\.mypy_cache|\.ruff_cache|\.cache|\.venv|venv|node_modules)(/|$)' \
    '\.(db|sqlite|sqlite3|sqlitedb)(-|$|/)' \
    '\.(sql|dump|bak|backup|old|zip|7z|rar|log|enc|gpg|age|aes|crypt|key|pem|p12|pfx|crt|cer|der|jks|keystore|p7b|p7c)(\.|$|/)' \
    '(^|/)(id_rsa|id_ed25519)([^/]*$)' '(^|/)logs(/|$)'; do
    if grep -Eiq -- "$forbidden" "$work_dir/archive.list.without-release"; then
        grep -Ei -- "$forbidden" "$work_dir/archive.list.without-release" >&2 || true
        fail "forbidden path found in deployment source archive"
    fi
done
if grep -Ei '(^|/)\.env($|\.)' "$listing" | grep -Ev '(^|/)\.env\.example$' > "$work_dir/forbidden-env"; then
    cat "$work_dir/forbidden-env" >&2
    fail "environment file other than .env.example found in deployment source archive"
fi

for path in "${required_paths[@]}"; do
    grep -Fqx "./$path" "$listing" || fail "archive verification failed; missing $path"
done
if [[ -n "$output_rel" ]] && grep -Fq "./$output_rel" "$listing"; then
    fail "output archive included itself"
fi

# Inspect stored tar modes, not only the staging tree. No group/world writable
# source entry is permitted; known entrypoints must remain executable.
python3 - "$tmp_archive" <<'PY'
import sys, tarfile

archive = sys.argv[1]
executables = {
    "bootstrap.sh", "install-online.sh", "install-rust-production.sh", "install.sh",
    "install-rust-staging.sh",
}
with tarfile.open(archive, "r:gz") as tf:
    for member in tf.getmembers():
        name = member.name.removeprefix("./").rstrip("/")
        mode = member.mode & 0o777
        if member.uid != 0 or member.gid != 0:
            raise SystemExit(
                f"unsafe archive ownership uid={member.uid} gid={member.gid}: {member.name}"
            )
        if mode & 0o022:
            raise SystemExit(f"unsafe group/world writable mode {mode:04o}: {member.name}")
        if member.isdir() and mode != 0o755:
            raise SystemExit(f"unexpected directory mode {mode:04o}: {member.name}")
        if member.isfile() and name in executables and mode != 0o755:
            raise SystemExit(f"required entrypoint is not mode 0755: {member.name}")
PY

mv -f -- "$tmp_archive" "$output_abs"
(
    cd -- "$(dirname -- "$output_abs")"
    sha256sum "$(basename -- "$output_abs")" > "$(basename -- "$output_abs").sha256"
)

echo "Deployment source bundle: $output_abs"
echo "SHA-256 sidecar: $output_abs.sha256"
cat "$output_abs.sha256"
