from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
BOOTSTRAP = (ROOT / "bootstrap.sh").read_text(encoding="utf-8")
INSTALLER = (ROOT / "install-rust-production.sh").read_text(encoding="utf-8")
AGENT_UNIT = (ROOT / "host-agent" / "awg-panel-agent.service").read_text(encoding="utf-8")
PANEL_UNIT = (ROOT / "deploy" / "awg-panel.service").read_text(encoding="utf-8")
BACKUP_UNIT = (ROOT / "host-agent" / "awg-panel-backup-rust.service").read_text(encoding="utf-8")
PEERS_UNIT = (ROOT / "host-agent" / "awg-panel-peers-rust.service").read_text(encoding="utf-8")
PACKAGE_SCRIPT = (ROOT / "scripts" / "package-rust-production.sh").read_text(encoding="utf-8")


def test_bootstrap_uses_native_installer_and_does_not_install_docker() -> None:
    assert "./install-rust-production.sh --profile full --admin-password-file" in BOOTSTRAP
    assert "./install.sh" not in BOOTSTRAP
    base = BOOTSTRAP.split("stage_base() {", 1)[1].split("verify_base() {", 1)[0]
    assert "apt-get install -y docker" not in base.lower()
    assert "libsqlite3-0" in base
    assert "docker info" not in BOOTSTRAP


def test_installer_is_explicitly_full_profile_and_clean_cutover_only() -> None:
    assert '[[ "$PROFILE" == full ]]' in INSTALLER
    assert "feature-aware" in INSTALLER
    assert "implicit Python→Rust cutover" in INSTALLER
    assert "target/release/host-agent" in INSTALLER
    assert "target/release/panel-web" in INSTALLER
    assert "--admin-password " not in INSTALLER
    assert "--admin-password-file" in INSTALLER
    assert "--defer-profile-engines" in INSTALLER
    assert 'readonly PANEL_BIND=0.0.0.0' in INSTALLER
    assert '[[ "$PANEL_BIND" == 0.0.0.0 ]]' in INSTALLER


def test_bootstrap_defers_only_hysteria_and_telemt_until_after_panel_start() -> None:
    panel = BOOTSTRAP.split("stage_panel() {", 1)[1].split("verify_panel() {", 1)[0]
    assert "--defer-profile-engines" in panel
    assert "./install-rust-production.sh" in panel
    assert 'INTERFACE=$AWG_IF' in panel
    assert 'local bin=/usr/local/bin/hysteria' in BOOTSTRAP
    assert 'local bin=/bin/telemt' in BOOTSTRAP
    assert 'unit_active hysteria-server' in BOOTSTRAP
    assert 'unit_active telemt' in BOOTSTRAP


def test_bootstrap_release_archive_path_is_initialized_and_verified() -> None:
    panel = BOOTSTRAP.split("stage_panel() {", 1)[1].split("verify_panel() {", 1)[0]
    assert 'AWG_PANEL_RELEASE_ARCHIVE=${AWG_PANEL_RELEASE_ARCHIVE:-}' in BOOTSTRAP
    assert '[[ -n "$AWG_PANEL_RELEASE_ARCHIVE" && -f "$AWG_PANEL_RELEASE_ARCHIVE" && ! -L "$AWG_PANEL_RELEASE_ARCHIVE" && -s "$AWG_PANEL_RELEASE_ARCHIVE" ]]' in panel
    assert 'sha256sum -c "$(basename "$AWG_PANEL_RELEASE_ARCHIVE").sha256"' in panel
    assert 'NF != 2 || length($1) != 64 || $1 ~ /[^[:xdigit:]]/ || $2 != expected' in panel
    assert '"$archive_entries" == "SHA256SUMS host-agent panel-web "' in panel
    assert 'tar -tvzf "$AWG_PANEL_RELEASE_ARCHIVE"' in panel
    assert 'sha256sum -c SHA256SUMS' in panel
    assert 'install -o root -g root -m 0755 "$release_tmp/host-agent" "$release_dir/host-agent"' in panel
    assert 'install -o root -g root -m 0755 "$release_tmp/panel-web" "$release_dir/panel-web"' in panel
    assert 'if [[ ! -x "$release_dir/host-agent"' not in panel


def test_production_installer_installs_production_units_not_staging_units() -> None:
    assert '"$ROOT/host-agent/awg-panel-agent.service"' in INSTALLER
    assert '"$ROOT/deploy/awg-panel.service"' in INSTALLER
    assert '"$ROOT/host-agent/awg-panel-agent-rust.service"' not in INSTALLER
    assert '"$ROOT/deploy/awg-panel-rust.service"' not in INSTALLER
    assert 'EnvironmentFile=/etc/awg-panel/panel.env' in PANEL_UNIT
    assert 'Wants=awg-panel-agent.service' in PANEL_UNIT
    assert 'Requires=awg-panel-agent.service' not in PANEL_UNIT
    assert 'Environment=AGENT_CONFIG=/etc/awg-panel/agent.conf' in AGENT_UNIT
    assert 'ExecStart=/usr/local/bin/host-agent --apply' in PEERS_UNIT
    assert 'After=awg-quick@awg0.service' in PEERS_UNIT
    assert 'Requires=awg-quick@awg0.service' in PEERS_UNIT
    assert 'PartOf=awg-quick@awg0.service' in PEERS_UNIT
    assert 'Environment=AGENT_CONFIG=/etc/awg-panel/agent.conf' in PEERS_UNIT
    assert 'awg-panel-peers.service' in INSTALLER


def test_installer_checks_required_tools_and_profile_engine_presence() -> None:
    for tool in ("systemd-tmpfiles", "jq", "openssl", "systemd-analyze", "ldd"):
        assert tool in INSTALLER
    assert 'ldd -r "$binary"' in INSTALLER
    assert "not found" in INSTALLER
    for engine in ("amneziawg", "hysteria2", "mtproto"):
        assert engine in INSTALLER
    assert 'systemctl is-active --quiet "awg-quick@${INTERFACE}.service"' in INSTALLER
    assert "systemctl is-active --quiet hysteria-server.service" in INSTALLER
    assert "systemctl is-active --quiet telemt.service" in INSTALLER
    assert "refusing to replace an existing panel service" in INSTALLER
    assert "refusing to replace an existing backup service" in INSTALLER
    assert 'systemctl show -p MainPID --value awg-panel.service' in INSTALLER
    assert 'pid=$panel_pid,' in INSTALLER
    assert 'TCP port $PANEL_PORT is occupied by a process other than awg-panel.service' in INSTALLER


def test_production_os_and_glibc_baseline_is_ubuntu_2404() -> None:
    assert 'VERSION_ID:-} == 24.04' in INSTALLER
    assert 'VERSION_ID:-} == 24.04' in BOOTSTRAP
    assert "GLIBC 2.39 baseline" in BOOTSTRAP
    assert "MAX_SUPPORTED_GLIBC=2.39" in INSTALLER
    assert "Ubuntu 22.04 в этом варианте не поддерживается" in (ROOT / "docs" / "deploy-aeza.md").read_text(encoding="utf-8")


def test_release_packaging_checks_actual_pinned_rustc_and_glibc_239() -> None:
    assert 'channel = "1.93.1"' in (ROOT / "rust-toolchain.toml").read_text(encoding="utf-8")
    assert "uname -m" in PACKAGE_SCRIPT and "x86_64" in PACKAGE_SCRIPT
    assert "glibc 2.39" in PACKAGE_SCRIPT
    assert 'command -v rustc' in PACKAGE_SCRIPT
    assert 'rustc --version' in PACKAGE_SCRIPT
    assert 'requires $expected_rustc' in PACKAGE_SCRIPT
    assert "readelf --version-info" in PACKAGE_SCRIPT
    assert "SHA256SUMS" in PACKAGE_SCRIPT
    assert "--owner=0 --group=0 --numeric-owner" in PACKAGE_SCRIPT
    assert "pkg-config --exists sqlite3" in PACKAGE_SCRIPT
    assert "libsqlite3-dev" in PACKAGE_SCRIPT


def test_production_units_use_production_paths_and_least_privilege() -> None:
    assert "AGENT_CONFIG=/etc/awg-panel/agent.conf" in AGENT_UNIT
    assert "ExecStart=/usr/local/bin/host-agent --serve" in AGENT_UNIT
    assert "ReadWritePaths=/run/awg-panel /etc/amnezia/amneziawg /etc/hysteria /var/backups/awg-panel" in AGENT_UNIT
    assert "User=awg-panel" in PANEL_UNIT
    assert "DATA_DIR=/var/lib/awg-panel" in PANEL_UNIT
    assert "AGENT_SOCKET=/run/awg-panel/agent.sock" in PANEL_UNIT
    assert "ExecStart=/usr/local/bin/panel-web" in PANEL_UNIT
    assert "ExecStart=/usr/local/bin/host-agent --backup" in BACKUP_UNIT
    assert "Environment=AGENT_CONFIG=/etc/awg-panel/agent.conf" in BACKUP_UNIT


def test_installer_preserves_existing_secrets_and_does_not_remove_legacy_resources() -> None:
    assert 'if [[ ! -e "$ETC_DIR/agent.conf" ]]' in INSTALLER
    assert 'if [[ ! -e "$ETC_DIR/backup.key" ]]' in INSTALLER
    assert 'if [[ ! -e "$ETC_DIR/panel.env" ]]' in INSTALLER
    for forbidden in ("docker system prune", "docker compose down", "rm -rf /opt/awg-panel", "ufw reset", "systemctl disable docker"):
        assert forbidden not in INSTALLER


def test_fail2ban_native_config_is_not_docker_specific() -> None:
    config = (ROOT / "host-agent" / "fail2ban-native" / "awg-panel.conf").read_text(encoding="utf-8")
    assert "DOCKER-USER" not in config
    assert "awg-panel-docker" not in config
    assert "__PANEL_PORT__" in config
    assert "__HY2_PORT__" in config


def test_release_workflow_runs_regression_checks_before_packaging() -> None:
    workflow = (ROOT / ".github" / "workflows" / "publish-production.yml").read_text(encoding="utf-8")
    checks = workflow.split("- name: Run Rust, Python and shell regression checks", 1)[1].split(
        "- name: Build and package Rust production binaries", 1
    )[0]
    for command in (
        "cargo fmt --all -- --check",
        "cargo test --locked --workspace",
        "cargo clippy --locked --workspace --all-targets -- -D warnings",
        "python3 -m pip install -r requirements-dev.txt",
        "python3 -m pytest -q",
        "bash -n \"$script\"",
    ):
        assert command in checks
