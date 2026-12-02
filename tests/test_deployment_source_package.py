from __future__ import annotations

import hashlib
import os
import shlex
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "package-deployment-source.sh"


def _run_package_script(
    script: Path,
    cwd: Path,
    output: Path | None = None,
    release_archive: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    args = [str(output)] if output is not None else []
    if os.name == "nt":
        wsl = shutil.which("wsl.exe")
        if wsl is None:
            pytest.skip("WSL is required to run the Linux packaging script on Windows")
        drive = script.drive.rstrip(":").lower()
        if not drive:
            pytest.skip("the packaging test temporary directory must be on a mounted Windows drive")
        def to_wsl(path: Path) -> str:
            path_drive = path.drive.rstrip(":").lower()
            if not path_drive:
                raise ValueError(f"path must be on a mounted Windows drive: {path}")
            relative = str(path).split(":", 1)[1].replace("\\", "/").lstrip("/")
            return f"/mnt/{path_drive}/{relative}"

        converted = to_wsl(script)
        converted_args = [to_wsl(output)] if output is not None else []
        prefix = (
            f"AWG_PANEL_RELEASE_ARCHIVE={shlex.quote(to_wsl(release_archive))} "
            if release_archive is not None
            else ""
        )
        command = prefix + " ".join(shlex.quote(part) for part in ["bash", converted, *converted_args])
        return subprocess.run(
            [wsl, "bash", "-lc", f"cd {shlex.quote(to_wsl(cwd))} && {command}"],
            text=True,
            capture_output=True,
            check=False,
        )
    env = os.environ.copy()
    if release_archive is not None:
        env["AWG_PANEL_RELEASE_ARCHIVE"] = str(release_archive)
    return subprocess.run(
        ["bash", str(script), *args],
        cwd=cwd,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )


def _write(path: Path, content: str = "fixture\n") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as stream:
        stream.write(content)


def _make_release_archive(root: Path, filename: str = "awg-panel-rust-amd64.tar.gz") -> None:
    release = root / "dist" / filename
    release.parent.mkdir(parents=True, exist_ok=True)
    payload = root / "release-payload"
    payload.mkdir()
    for name in ("host-agent", "panel-web", "SHA256SUMS"):
        _write(payload / name)
    with tarfile.open(release, "w:gz") as archive:
        for name in ("SHA256SUMS", "host-agent", "panel-web"):
            archive.add(payload / name, arcname=name)
    digest = hashlib.sha256(release.read_bytes()).hexdigest()
    _write(release.with_name(release.name + ".sha256"), f"{digest}  {release.name}\n")


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash is required")
def test_deployment_source_bundle_contains_worktree_and_release_but_excludes_sensitive_artifacts(
    tmp_path: Path,
) -> None:
    root = tmp_path / "project"
    (root / "scripts").mkdir(parents=True)
    shutil.copy2(SCRIPT, root / "scripts" / SCRIPT.name)
    for required in (
        "bootstrap.sh",
        "install-online.sh",
        "install-rust-production.sh",
        "scripts/package-rust-production.sh",
        "rust-toolchain.toml",
        "Cargo.toml",
        "Cargo.lock",
        "config/profiles.json",
        "deploy/awg-panel.service",
        "host-agent/agent.conf.example",
        "host-agent/awg-panel-agent.service",
        "host-agent/awg-panel-peers-rust.service",
        "host-agent/awg-panel-backup-rust.service",
        "host-agent/awg-panel-backup-rust.timer",
        "host-agent/fail2ban-native/awg-panel.conf",
        "host-agent/fail2ban-native/awg-panel.local.example",
        "crates/panel-web/src/main.rs",
        "docs/rust-migration.md",
        "scripts/untracked-helper.sh",
        "install.sh",
        "install-rust-staging.sh",
        "host-agent/helper.py",
    ):
        _write(root / required)
    _write(root / "host-agent/helper.py", "#!/usr/bin/env python3\nprint('ok')\n")
    _write(root / ".env.example", "EXAMPLE=value\n")

    forbidden = (
        ".env",
        ".env.production",
        ".git/config",
        ".tmp-diff/patch.txt",
        ".pytest-tmp/test-case/current",
        "target/debug/app",
        ".venv/bin/python",
        "pkg/node_modules/module/index.js",
        "__pycache__/module.pyc",
        ".pytest_cache/state",
        "data/panel.sqlite3",
        "data/panel.sqlite3-wal",
        "data/panel.db-shm",
        "secrets/server.key",
        "secrets/server.pem",
        "secrets/server.crt",
        "logs/panel.log",
        "backups/backup.tar.gz.enc",
    )
    for path in forbidden:
        _write(root / path)

    _make_release_archive(root)
    output = root / "dist" / "awg-panel-deployment-source.tar.gz"
    result = _run_package_script(root / "scripts" / SCRIPT.name, root)
    assert result.returncode == 0, result.stdout + result.stderr
    assert output.is_file()
    assert Path(f"{output}.sha256").is_file()

    with tarfile.open(output, "r:gz") as archive:
        names = set(archive.getnames())
        members = {
            member.name.removeprefix("./").rstrip("/"): member
            for member in archive.getmembers()
        }
    normalized = {name.removeprefix("./").rstrip("/") for name in names}
    for required in (
        "bootstrap.sh",
        "install-online.sh",
        "install-rust-production.sh",
        "scripts/package-rust-production.sh",
        "scripts/package-deployment-source.sh",
        "install.sh",
        "install-rust-staging.sh",
        "host-agent/helper.py",
        "rust-toolchain.toml",
        "Cargo.toml",
        "Cargo.lock",
        "config/profiles.json",
        "deploy/awg-panel.service",
        "host-agent/agent.conf.example",
        "host-agent/awg-panel-agent.service",
        "host-agent/awg-panel-peers-rust.service",
        "host-agent/awg-panel-backup-rust.service",
        "host-agent/awg-panel-backup-rust.timer",
        "host-agent/fail2ban-native/awg-panel.conf",
        "host-agent/fail2ban-native/awg-panel.local.example",
        "crates/panel-web/src/main.rs",
        "docs/rust-migration.md",
        "scripts/untracked-helper.sh",
        ".env.example",
        "dist/awg-panel-rust-amd64.tar.gz",
        "dist/awg-panel-rust-amd64.tar.gz.sha256",
    ):
        assert required in normalized
    for path in forbidden:
        assert path not in normalized
    assert "dist/awg-panel-deployment-source.tar.gz" not in normalized
    assert "dist/awg-panel-deployment-source.tar.gz.sha256" not in normalized

    for name, member in members.items():
        assert member.uid == 0, f"archive member is not owned by root: {name} (uid={member.uid})"
        assert member.gid == 0, f"archive member group is not root: {name} (gid={member.gid})"
        mode = member.mode & 0o777
        assert mode & 0o022 == 0, f"group/world writable archive member: {name} ({mode:o})"
        if member.isdir():
            assert mode == 0o755, f"directory mode not normalized: {name} ({mode:o})"
        elif member.isfile():
            assert mode in (0o644, 0o755), f"unexpected regular-file mode: {name} ({mode:o})"
    for name in (
        "bootstrap.sh",
        "install-online.sh",
        "install-rust-production.sh",
        "scripts/package-rust-production.sh",
        "scripts/package-deployment-source.sh",
        "install.sh",
        "install-rust-staging.sh",
        "scripts/untracked-helper.sh",
        "host-agent/helper.py",
    ):
        assert members[name].mode & 0o777 == 0o755

    if os.name != "nt":
        extracted = tmp_path / "extracted"
        extracted.mkdir()
        with tarfile.open(output, "r:gz") as archive:
            archive.extractall(extracted, filter="data")
        for name in (
            "bootstrap.sh", "install-online.sh", "install-rust-production.sh", "install.sh",
            "install-rust-staging.sh", "scripts/package-rust-production.sh",
            "scripts/untracked-helper.sh", "host-agent/helper.py",
        ):
            assert (extracted / name).stat().st_mode & 0o777 == 0o755

    sidecar = Path(f"{output}.sha256").read_text(encoding="utf-8").split()[0]
    assert sidecar == hashlib.sha256(output.read_bytes()).hexdigest()


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash is required")
def test_deployment_source_bundle_refuses_invalid_release_sidecar(tmp_path: Path) -> None:
    root = tmp_path / "project"
    (root / "scripts").mkdir(parents=True)
    shutil.copy2(SCRIPT, root / "scripts" / SCRIPT.name)
    for required in (
        "bootstrap.sh",
        "install-rust-production.sh",
        "scripts/package-rust-production.sh",
        "rust-toolchain.toml",
        "Cargo.toml",
        "Cargo.lock",
        "config/profiles.json",
    ):
        _write(root / required)
    _make_release_archive(root)
    with (root / "dist" / "awg-panel-rust-amd64.tar.gz").open("ab") as release:
        release.write(b"tampered")

    result = _run_package_script(root / "scripts" / SCRIPT.name, root)
    assert result.returncode != 0
    assert "SHA-256 verification failed" in result.stderr


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash is required")
@pytest.mark.parametrize("collision", ("release", "release-sidecar"))
def test_deployment_source_bundle_rejects_output_path_collisions(
    tmp_path: Path,
    collision: str,
) -> None:
    root = tmp_path / "project"
    (root / "scripts").mkdir(parents=True)
    shutil.copy2(SCRIPT, root / "scripts" / SCRIPT.name)
    for required in (
        "bootstrap.sh",
        "install-rust-production.sh",
        "scripts/package-rust-production.sh",
        "rust-toolchain.toml",
        "Cargo.toml",
        "Cargo.lock",
        "config/profiles.json",
    ):
        _write(root / required)
    _make_release_archive(root)
    release = root / "dist" / "awg-panel-rust-amd64.tar.gz"
    output = release if collision == "release" else Path(f"{release}.sha256")

    result = _run_package_script(root / "scripts" / SCRIPT.name, root, output)
    assert result.returncode != 0
    assert "collides with release archive or its checksum sidecar" in result.stderr
    assert release.is_file()
    assert Path(f"{release}.sha256").is_file()


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash is required")
def test_deployment_source_bundle_rejects_output_sidecar_equal_to_release_archive(
    tmp_path: Path,
) -> None:
    root = tmp_path / "project"
    (root / "scripts").mkdir(parents=True)
    shutil.copy2(SCRIPT, root / "scripts" / SCRIPT.name)
    release = root / "dist" / "release.sha256"
    _make_release_archive(root, "release.sha256")
    output = root / "dist" / "release"

    result = _run_package_script(
        root / "scripts" / SCRIPT.name,
        root,
        output,
        release_archive=release,
    )
    assert result.returncode != 0
    assert "deployment output checksum path collides with release archive" in result.stderr
    assert release.is_file()
    assert Path(f"{release}.sha256").is_file()
