# Rust systemd integration

> **Current status (2026-12-02):** two separate installation paths now exist.
> `install-rust-staging.sh` remains isolated test-only (mock engines, port 44091).
> `install-rust-production.sh` installs the Rust services into the production
> paths below and is called by `bootstrap.sh` after the AmneziaWG stage. It only
> accepts the `full` profile because reduced-profile UI feature gating is not
> implemented. The production path has local static/unit checks but still needs
> a clean Ubuntu 24.04 install plus a complete backup/restore rehearsal before
> it is approved for the Aeza reinstall.

`host-agent/awg-panel-agent-rust.service` and `deploy/awg-panel-rust.service`
are staging-only units. Production uses `host-agent/awg-panel-agent.service`
and `deploy/awg-panel.service`; it deliberately keeps the same systemd unit
names as the prior host-agent, so the production installer refuses to replace
an existing non-Rust `awg-panel-agent.service` implicitly. `install.sh` remains
the separate legacy Python/Docker installer and is not called by `bootstrap.sh`.

## Expected installation layout

- Binary: `/usr/local/bin/host-agent` (`cargo build --release -p host-agent`)
- Panel binary: `/usr/local/bin/panel-web` (`cargo build --release -p panel-web`)
- Configuration: `/etc/awg-panel/agent.conf`, mode `0600`, owner `root:root`
- Panel environment: `/etc/awg-panel/panel.env`, owner `root:root`, mode `0600`,
  containing a `SESSION_SECRET` of at least 32 characters and the initial
  `ADMIN_PASSWORD` for a new database (systemd reads this file before dropping
  privileges)
- Socket: `/run/awg-panel/agent.sock`, mode `0660`, group `awg-panel`
- Panel service identity: user and primary group `awg-panel`; the numeric GID is
  allocated by the target host and written into `SOCKET_GROUP` in `agent.conf`
- Panel database: `/var/lib/awg-panel/panel.sqlite3`, mode `0600`
- Panel audit log: `/var/log/awg-panel/audit.log`
- AWG managed peers and interface configuration: paths from `agent.conf`,
  defaulting to `/etc/amnezia/amneziawg/`
- Hysteria2 configuration: path from `agent.conf`, defaulting to
  `/etc/hysteria/config.yaml`
- Encrypted backup output: path from `agent.conf`, defaulting to
  `/var/backups/awg-panel/`

The agent runs as root because it performs allowlisted privileged operations.
`ProtectSystem=strict` is retained; write access is limited to the runtime
directory, `/etc/amnezia/amneziawg`, `/etc/hysteria`, and
`/var/backups/awg-panel`. The installer currently accepts only the `full`
profile and creates `/etc/hysteria` before starting the agent. If `agent.conf`
overrides these paths, the unit's writable-path list must be reviewed and
updated before enabling the service.

The web panel runs unprivileged and binds to the configured `PANEL_BIND` and
`PANEL_PORT` values (the standalone default is `127.0.0.1:5000`; the production
bootstrap defaults to `127.0.0.1:44090`). The public online installer selects
`PANEL_BIND=0.0.0.0` and prompts for a fixed TCP port or a random free port.
The bootstrap adds a UFW allow rule only when the public bind is selected and
UFW is already active; it does not enable UFW or modify provider-level firewalls.
The direct public `http://IP:PORT` endpoint has no TLS: credentials and session
cookies are not encrypted in transit. Do not treat it as safe for administration
over untrusted networks; HTTPS must be provided separately. The panel requires the Rust
agent unit. Its `DATA_DIR` default is `/var/lib/awg-panel`;
the Rust agent's `BACKUP_SOURCE_DB` default now points to the matching
`/var/lib/awg-panel/panel.sqlite3`. The installer must create the panel
environment file securely and remove the one-time `ADMIN_PASSWORD` entry only
after successful initial database creation; the `SESSION_SECRET` must remain
stable across restarts. Generated secrets and passwords must not be committed.

## Local validation

From the repository root, build the agent and validate the unit syntax:

```bash
cargo build -p host-agent -p panel-web
bash scripts/test-rust-systemd-unit.sh
```

The validation script copies both units to temporary files, substitutes the
locally built binary paths for `/usr/local/bin/host-agent` and
`/usr/local/bin/panel-web`, and runs `systemd-analyze verify`. It does not
install or execute either service.

## Production bootstrap and release package

`bootstrap.sh` now uses the native Rust route and no longer calls `install.sh`.
The legacy `install.sh` remains available as the separate Python/Docker installer
but is not part of the production bootstrap. The Rust installer refuses an
implicit replacement of existing non-Rust agent, panel, or backup units and
refuses to ignore an existing legacy Python database.

The public one-command entrypoint is `install-online.sh`:

```bash
curl -fsSL https://raw.githubusercontent.com/dimmaust/panel_awg_hysteria2/main/install-online.sh | sudo bash
```

`.github/workflows/publish-production.yml` builds on `ubuntu-24.04` for every push
to `main`, creates a root-owned deployment bundle and publishes an immutable
commit-tagged GitHub Release as the latest release. The online installer verifies
the downloaded bundle SHA-256 and archive member types/ownership/modes before
extracting it, then verifies the embedded Rust release checksum before invoking
the native bootstrap. It refuses to overwrite an existing panel/database and
asks for the permanent operator IP and optional additional operator IPs before package updates.
These addresses populate the Fail2ban `ignoreip` list. Non-interactive native bootstrap runs
must pass `OPERATOR_STATIC_IP` explicitly.

The Aeza bootstrap order is `base → awg → panel → hysteria → telemt → mtproxyl →
fail2ban`. The panel is started before Hysteria2 because Hysteria2 authentication
calls the panel's loopback endpoint. `--defer-profile-engines` skips only the
Hysteria2/Telemt preflight during that bootstrap stage; each later engine stage
performs its own checks. Direct calls to `install-rust-production.sh` require
all profile engines to be installed, configured, and active.

The production target is Ubuntu 24.04 amd64 (GLIBC 2.39). Ubuntu 22.04 is not
supported by this native release. The VPS does not compile Rust. Build a
Linux/amd64 release package on the operator's Linux build host:

```bash
bash scripts/package-rust-production.sh
```

The package contains only `host-agent`, `panel-web`, and `SHA256SUMS`, plus a
SHA-256 sidecar. The packaging script verifies the actual `rustc --version`
against the exact version in `rust-toolchain.toml` (plain distro Cargo does not
apply that file without rustup) and rejects binaries requiring a newer GLIBC
than 2.39. Transfer
the archive and sidecar to the VPS, then pass its path as
`AWG_PANEL_RELEASE_ARCHIVE=/path/to/awg-panel-rust-amd64.tar.gz` when running
`bootstrap.sh`. The archive is required on every `panel` stage run, including
reruns. The bootstrap verifies the sidecar, exact archive member list, and both
binary checksums, then replaces both files in `target/release` from that verified
archive. Existing files in `target/release` cannot bypass verification.

The installer writes the production units, config, component manifest, and
secret files with explicit ownership/modes. It starts the agent before the
panel, checks the socket owner/group/mode and `/healthz`, then removes the
one-time `ADMIN_PASSWORD` from `panel.env` and restarts the panel. The full
bootstrap finishes by creating and checking an encrypted backup of the
installed stack. The backup encryption key at `/etc/awg-panel/backup.key` must
be copied off-node; an archive without that key is not recoverable.

Local acceptance still does not prove a real clean-host engine deployment.
Before the Aeza reinstall, the release package, backup archive and key must be
used in a disposable Ubuntu 24.04 install/restore rehearsal, including actual
AWG, Hysteria2, Telemt, MTProxyL/Zapret2 and Fail2ban service validation.

## Verified side-by-side staging deployment

`install-rust-staging.sh` is an explicit staging-only installer. It does not
replace or modify `install.sh`, stop the Python panel, remove Docker resources,
or restart the AWG, Hysteria2, Telemt, or Fail2ban services. It creates:

- panel identity `awg-panel-rust` and matching socket group;
- `/var/lib/awg-panel-rust/panel.sqlite3`, populated using SQLite's online
  Backup API when the Python database is present;
- `/etc/awg-panel-rust/agent.conf` and `panel.env`, both root-owned `0600`;
- `/run/awg-panel-rust/agent.sock`, owned by `root:awg-panel-rust`, mode `0660`;
- `/var/lib/awg-panel-rust-agent` for isolated agent-side configuration;
- `/var/backups/awg-panel-rust` for isolated encrypted backup output;
- `awg-panel-agent-rust.service` and `awg-panel-rust.service`;
- a panel bound only to `127.0.0.1:44091`.

The staging agent deliberately uses mock AWG, Hysteria2, and Fail2ban command
wrappers and has the Telemt Control API disabled. Its AWG/Hysteria2 files and
certificate are synthetic. This is intentional: UI, socket, service, database,
and allowlisted protocol testing must not mutate the real upstream services.
It is not a live-engine integration test and does not validate Telemt API
compatibility.

The source Python database is copied, never shared. Rust and Python must not
open the same SQLite file concurrently. The copied administrator account keeps
the same login and password hash as the Python panel. To open the staging UI,
create an SSH tunnel from the administrator workstation:

```bash
ssh -L 44091:127.0.0.1:44091 aeza
```

Then browse to `http://127.0.0.1:44091/`. The port is not exposed on the public
interface. The original Python panel remains on its existing port and is the
rollback path.

The installer is idempotent for its own staging resources. It preserves the
Rust database and existing environment/config files on rerun, verifies the
staging-specific agent paths before starting, reloads systemd, restarts only
the two Rust services, and checks `/healthz` plus socket ownership/mode.
`--profile` validates `config/profiles.json` and writes a root-owned component
manifest; it does not install or start the upstream engines.

## Staging verification completed

On Ubuntu 24.04 x86_64, the following checks passed:

- `cargo fmt --all -- --check`;
- `cargo test --workspace`: 150 passed (7 protocol, 74 host-agent, 6
  panel-core, 63 panel-web);
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`;
- `cargo build --release --workspace`;
- `systemd-analyze verify` for all five production Rust units: panel, agent,
  peers oneshot, backup service, and backup timer;
- Rust panel `/healthz`, login form/CSRF field, static CSS and anonymous
  redirect checks;
- unprivileged panel-user access to the Rust Unix socket, including settings,
  AWG status/peers, Hysteria config, Fail2ban mock, disabled Telemt response,
  and backup metadata;
- SQLite `PRAGMA quick_check` and equality of row counts between the Python
  source database and the Rust snapshot for administrator, VPN users,
  Hysteria users, and Hysteria traffic tables.
- A temporary second Rust host-agent, configured from a protected copy of the
  real engine config but with a separate socket and backup directory, was
  compared read-only with the Python host-agent. AWG status/peers, Hysteria2
  config/stats/streams, Telemt Control API status/users/stats, and Fail2ban
  status matched on the meaningful fields. Hysteria2 Stats API and streams
  returned successfully; Telemt Control API was reachable; Fail2ban reported
  four jails. No mutating operation was sent. The temporary live agent and its
  config were removed after the probe.

The panel runs as `awg-panel-rust`; the host-agent runs as root. The socket is
`root:awg-panel-rust 0660`. The Rust panel listens only on loopback. The Python
container, Python host-agent, AWG interface, Hysteria2 and Telemt were still
active after installation.

The portable 169-case Python/Rust differential harness also passed on this
Ubuntu host: **169/169**. Its date-expiry fixture now uses a date relative to
the test run, avoiding a stale fixed date that made a correctly expired user
look like an enable/rotate regression.

Remaining before production cutover: test stateful operations against
disposable live-engine fixtures, review live-engine writable paths, and rehearse
the complete engine/config rollback. Do not switch the Python services based
only on these staging checks.

The 2026-12-02 local regression recheck also passed `cargo fmt`, all 150 Rust
tests, Clippy with warnings denied, and the release build. The Python/Rust HTTP
differential harness passed 169/169 cases using the Windows Python environment
through WSL. These results do not change the staging-only scope of this
installer or the remaining production cutover requirements.
