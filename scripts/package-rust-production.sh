#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
OUTPUT="${1:-$ROOT/dist/awg-panel-rust-amd64.tar.gz}"

fail() { echo "ERROR: $*" >&2; exit 1; }
[[ "$(uname -m)" == x86_64 ]] || fail "build on Linux x86_64; target VPS architecture is amd64"
[[ "$(uname -s)" == Linux ]] || fail "build on Linux; Windows/macOS binaries are not deployable"
command -v cargo >/dev/null 2>&1 || fail "cargo/rustup is required (rust-toolchain.toml pins Rust 1.93.1)"
command -v rustc >/dev/null 2>&1 || fail "rustc is required (rust-toolchain.toml pins Rust 1.93.1)"
command -v readelf >/dev/null 2>&1 || fail "readelf is required (install binutils)"
command -v sha256sum >/dev/null 2>&1 || fail "sha256sum is required"
command -v sort >/dev/null 2>&1 || fail "sort is required"
command -v pkg-config >/dev/null 2>&1 || fail "pkg-config is required (install pkg-config and libsqlite3-dev)"
pkg-config --exists sqlite3 || fail "SQLite development files are missing (install libsqlite3-dev and pkg-config)"

# Cargo only honors rust-toolchain.toml when invoked through rustup. Distro
# packages commonly provide plain cargo/rustc and silently ignore that file.
expected_rustc="$(sed -nE 's/^[[:space:]]*channel[[:space:]]*=[[:space:]]*"([0-9]+\.[0-9]+\.[0-9]+)"[[:space:]]*$/\1/p' "$ROOT/rust-toolchain.toml")"
[[ "$expected_rustc" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] ||
    fail "rust-toolchain.toml must pin an exact Rust version"
actual_rustc="$(rustc --version | awk '{print $2}')"
[[ "$actual_rustc" == "$expected_rustc" ]] ||
    fail "rustc $actual_rustc is active; rust-toolchain.toml requires $expected_rustc (install/select that compiler explicitly)"

# The production bootstrap target is Ubuntu 24.04 (glibc 2.39). The build host
# may be newer, but the actual ELF symbol requirements must not exceed 2.39.
target_glibc=2.39

cd "$ROOT"
cargo build --locked --release --workspace
agent="$ROOT/target/release/host-agent"
panel="$ROOT/target/release/panel-web"
[[ -x "$agent" && -x "$panel" ]] || fail "release build did not produce both binaries"

for binary in "$agent" "$panel"; do
    readelf -h "$binary" | grep -q 'Machine:.*Advanced Micro Devices X86-64' ||
        fail "$binary is not an x86_64 ELF executable"
    max_glibc="$(readelf --version-info "$binary" | grep -oE 'GLIBC_[0-9]+\.[0-9]+' | sort -Vu | tail -n1 | cut -d_ -f2)"
    [[ -n "$max_glibc" ]] || fail "cannot inspect GLIBC requirements in $binary"
    [[ "$(printf '%s\n%s\n' "$target_glibc" "$max_glibc" | sort -V | tail -n1)" == "$target_glibc" ]] ||
        fail "$binary requires GLIBC_$max_glibc; maximum supported is GLIBC_$target_glibc (Ubuntu 24.04)"
done

package_dir="$(mktemp -d)"
trap 'rm -rf -- "$package_dir"' EXIT
install -m 0755 "$agent" "$package_dir/host-agent"
install -m 0755 "$panel" "$package_dir/panel-web"
( cd "$package_dir" && sha256sum host-agent panel-web > SHA256SUMS )
install -d "$(dirname "$OUTPUT")"
tar --owner=0 --group=0 --numeric-owner -C "$package_dir" -czf "$OUTPUT" host-agent panel-web SHA256SUMS
(
    cd "$(dirname "$OUTPUT")"
    sha256sum "$(basename "$OUTPUT")" > "$(basename "$OUTPUT").sha256"
)
echo "Release archive: $OUTPUT"
cat "$OUTPUT.sha256"
