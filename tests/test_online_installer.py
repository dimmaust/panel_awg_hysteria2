from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
INSTALLER = (ROOT / "install-online.sh").read_text("utf-8")
WORKFLOW = (ROOT / ".github" / "workflows" / "publish-production.yml").read_text("utf-8")


def test_online_installer_is_a_root_only_ubuntu_2404_amd64_entrypoint() -> None:
    assert INSTALLER.startswith("#!/usr/bin/env bash\n")
    assert "set -Eeuo pipefail" in INSTALLER
    assert "${EUID:-$(id -u)} -eq 0" in INSTALLER
    assert "${ID:-} == ubuntu && ${VERSION_ID:-} == 24.04" in INSTALLER
    assert 'dpkg --print-architecture) == amd64' in INSTALLER
    assert "[[ -r /dev/tty ]]" in INSTALLER


def test_online_installer_selects_a_fixed_or_random_public_panel_port() -> None:
    assert "Panel TCP port:" in INSTALLER
    assert "secrets.randbelow" in INSTALLER
    assert 'listener.bind(("0.0.0.0", port))' in INSTALLER
    assert 'PANEL_BIND=0.0.0.0 PANEL_PORT="$PANEL_PORT"' in INSTALLER
    assert "10#$requested_port <= 65535" in INSTALLER
    assert "TCP port {port} is reserved" in INSTALLER
    assert "http://PUBLIC_IP:%s/login" in INSTALLER
    assert "no TLS" in INSTALLER


def test_online_installer_verifies_release_before_extracting_or_executing() -> None:
    checksum_check = INSTALLER.index('sha256sum --check --status "$ARCHIVE_NAME.sha256"')
    archive_validation = INSTALLER.index('python3 - "$archive"')
    extraction = INSTALLER.index('tar --no-same-owner --no-same-permissions -xzf "$archive"')
    bootstrap = INSTALLER.index('bash "$INSTALL_DIR/bootstrap.sh" "$@" </dev/tty')
    assert checksum_check < archive_validation < extraction < bootstrap
    assert "member.isfile() or member.isdir()" in INSTALLER
    assert "member.uid != 0 or member.gid != 0" in INSTALLER
    assert "member.mode & 0o022" in INSTALLER
    assert "member.name" in INSTALLER and ".." in INSTALLER
    nested_validation = INSTALLER.index('python3 - "$embedded"')
    bootstrap = INSTALLER.index('bash "$INSTALL_DIR/bootstrap.sh" "$@" </dev/tty')
    assert nested_validation < bootstrap
    assert 'names != required' in INSTALLER
    assert 'member.isfile()' in INSTALLER
    assert 'member.uid != 0 or member.gid != 0' in INSTALLER[nested_validation:]


def test_online_installer_forwards_bootstrap_stage_options() -> None:
    assert 'bash "$INSTALL_DIR/bootstrap.sh" "$@" </dev/tty' in INSTALLER


def test_online_installer_refuses_to_overlay_existing_panel_state() -> None:
    assert '"$INSTALL_DIR"' in INSTALLER
    assert "/etc/awg-panel/agent.conf" in INSTALLER
    assert "/var/lib/awg-panel/panel.sqlite3" in INSTALLER
    assert "refusing an in-place install" in INSTALLER


def test_production_release_workflow_builds_on_ubuntu_and_publishes_latest() -> None:
    assert "runs-on: ubuntu-24.04" in WORKFLOW
    assert "rustup toolchain install 1.93.1" in WORKFLOW
    assert "scripts/package-rust-production.sh" in WORKFLOW
    assert "scripts/package-deployment-source.sh" in WORKFLOW
    assert "contents: write" in WORKFLOW
    assert "gh release create" in WORKFLOW and "--latest" in WORKFLOW


def test_deployment_packager_includes_the_online_entrypoint_as_executable() -> None:
    packager = (ROOT / "scripts" / "package-deployment-source.sh").read_text("utf-8")
    assert "for executable in bootstrap.sh install-online.sh" in packager
    assert "    install-online.sh" in packager
    assert '"bootstrap.sh", "install-online.sh"' in packager
