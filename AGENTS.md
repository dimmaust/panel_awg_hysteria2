# Project instructions

## Scope

- This directory is the standalone working copy for `dimmaust/panel_awg_hysteria2`.
- Do not edit the sibling `proxy` directory; it is the source snapshot and remains
  an independent working tree with its own uncommitted changes.
- Keep all new implementation, tests and documentation in this repository.
- Do not commit or push to GitHub unless the user explicitly asks for it.

## Target architecture

- Native Ubuntu systemd installation; Docker is not a runtime dependency.
- Rust web panel and Rust privileged host-agent.
- Preserve SQLite data/schema compatibility and current HTML/CSS as the first UI
  migration path.
- Preserve the existing host-agent JSON protocol and externally used HTTP routes
  unless a versioned migration is explicitly designed.
- Keep AmneziaWG, Hysteria2 and Telemt as independently installable upstream engines.
- `config/profiles.json` is the source of truth for the installation profile matrix.
- Read `docs/architecture.md` before changing installer, process boundaries,
  persistence, authentication or service integration.

## Required profiles

- `full` (default): AmneziaWG + Hysteria2 + MTProto.
- `hysteria`: Hysteria2; MTProto is optional.
- `amnezia`: AmneziaWG; MTProto is optional.
- `mtproto`: MTProto only.

MTProxyL/Zapret2 is a separate optional extension, not the MTProto engine.
Fail2ban is optional host hardening. Do not install unselected engines or poll
services absent from the installed-component manifest.

## Safety and compatibility

- Never rotate existing credentials, keys, certificates or client links during
  a normal update.
- Never automatically remove Docker, migrate Docker volumes or delete existing
  service configuration.
- Back up SQLite and service configuration before any migration that changes
  persistent state.
- Keep privileged operations behind a fixed host-agent operation allowlist; no
  arbitrary shell command or user-controlled executable path.
- Preserve file permissions, atomic writes, rollback behavior and audit events.
- Do not copy `.env`, private keys, live tokens, production databases or runtime
  caches into source control.

## Validation

- Run the focused test first, then the full suite with a temporary directory
  outside the repository (`--basetemp "$env:TEMP\\panel-awg-pytest"` on Windows).
- For Rust code, run `cargo fmt --check`, `cargo clippy --all-targets --all-features`
  and `cargo test --workspace` when the Rust toolchain is available.
- Record any environment-specific skipped or failing test; do not silently
  classify it as a code failure or success.
