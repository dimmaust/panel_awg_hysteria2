# Rust migration status

## Initial workspace

The workspace currently contains two side-effect-free core crates, a native
host-agent crate, and the first Rust web-panel foundation:

- `panel-core`: parses and validates `config/profiles.json` and resolves required
  plus explicitly selected optional components. The JSON file remains the source
  of truth; the crate does not duplicate the profile matrix in production code.
- `agent-protocol`: defines the legacy JSON request/response boundary used over
  the Unix socket. It preserves arbitrary request fields and the legacy behavior
  for missing or non-string `operation` values. It performs no privileged work.
- `host-agent`: native host adapter slice. It reads the existing `agent.conf`
  format and environment overrides, invokes fixed executable paths directly
  (never through a shell), and implements `status`, `settings`, `peers`, the
  Fail2ban status/action operations `fail2ban` and `f2b`, Hysteria2 operations
  `hy2_stats`, `hy2_streams`, `hy2_kick`, `hy2_config`, `hy2_apply_config`, and
  `hysteria`, plus AmneziaWG peer lifecycle operations `create`, `enable`,
  `disable`, and `delete`.
  The complete legacy socket dispatch is now represented: the six MTProto/Telemt
  operations (`mtproto`, `mt_stats`, `mtproto_create`, `mtproto_action`,
  `mtproto_domain`, and `mtproto_pool`) use the configured Control API URL and
  Authorization header, fixed API paths, bounded JSON responses, and the
  existing user-field projection. Domain changes preserve revision checks via
  `If-Match` and use `reload=drain`; reload status polling is bounded. The
  read-only `backups` operation lists up to 20 newest encrypted archives and
  reports the configured retention and source/key presence.
  Mutations use an exclusive `flock` on `PEERS_DIR/.lock`; drop-ins are written
  through a same-directory temporary file, set to mode `0600`, then renamed.
  `create` removes its drop-in if `awg addconf` fails; `enable` restores the
  disabled filename if applying the peer fails. The CLI maintenance paths
  `--migrate` and `--apply` are also implemented: migration backs up the source
  interface config before atomically removing legacy blocks, and cleans up newly
  created drop-ins if the migration fails. `--apply` snapshots runtime peer keys
  and rolls back only peers newly added by the failed apply attempt; pre-existing
  runtime peers are not removed. The Unix socket server preserves the configured
  path, group attempt, `0660` mode, request-size bound, and JSON/newline framing.

The Rust panel and host-agent now have a production-native installation path.
`bootstrap.sh` calls `install-rust-production.sh`; it no longer calls the legacy
Python/Docker `install.sh` and no longer installs Docker as a panel prerequisite.
The legacy installer and Python implementation remain in the repository as a
separate reference/rollback path, but the Rust bootstrap is the intended clean
install path. No production VPS has been changed by this local work. `--migrate`,
`--apply`, `--backup`, and `--restore` are CLI-only maintenance paths, not socket
operations.

The production installer accepts only the `full` component profile because the
Rust UI does not yet feature-gate the reduced profiles. It installs the native
agent and panel units, creates the `awg-panel` system identity, writes
`/etc/awg-panel/agent.conf` and `panel.env`, preserves an existing backup key,
and refuses an implicit replacement of an existing non-Rust service or legacy
Python database. The bootstrap uses a checksum-verified Linux/amd64 release
archive; the VPS does not need a Rust toolchain. The packaging script checks
that the ELF binaries do not require GLIBC newer than 2.39 (Ubuntu 24.04).

The bootstrap order is AWG → panel → Hysteria2 → Telemt → MTProxyL/Zapret2 →
Fail2ban. Hysteria2 and Telemt are deferred during the panel's first start
because the Hysteria2 auth callback depends on the panel; their individual
stages perform the engine checks and configure the agent. The full run ends by
creating an encrypted backup of the configured database, AWG peers/interface,
panel environment, Hysteria2 config/certificate/key, Telemt config, and the
MTProxyL/Zapret2 config when present. The backup key remains separate and must
be stored off-node.

The current release build is produced with `cargo build --release -p host-agent`.
The Unix-socket smoke test is `bash scripts/test-rust-agent-socket.sh`; it starts
the binary with temporary paths, checks the socket mode and JSON/newline exchange,
and verifies that secret values are represented only by presence flags.
The CLI maintenance smoke test is `bash scripts/test-rust-agent-maintenance.sh`;
it exercises `--migrate` and `--apply` against a temporary interface config and a
fake AWG executable, without touching the host's real interface.
The Rust panel embeds all 14 HTML templates and its CSS at build time. Its
standalone release smoke test is `bash scripts/test-rust-panel-startup.sh`; it
starts the panel from a temporary working directory, checks health/login/CSS,
and verifies graceful shutdown on SIGTERM without a source checkout or runtime
template directory. The server also handles SIGINT for interactive use.

Latest local verification snapshot (2026-12-02): `cargo test --workspace`
passed 150 tests (7 protocol, 74 host-agent, 6 core, 63 web); `cargo fmt
--all -- --check`, Clippy with `-D warnings`, and `git diff --check` passed.
`cargo build --release --workspace` and
`bash scripts/test-rust-panel-startup.sh` passed; the smoke test exercised
health, embedded login template, CSS delivery and graceful shutdown from outside
the repository. During the runtime parity pass, expiry handling was corrected
to use Python-compatible truthiness for the host-agent `error` field, and
Hysteria2 traffic state plus daily aggregates are now committed atomically in
one SQLite transaction. Subsequent parity checks unified Python truthiness for
  host-agent `error` values across panel mutations, Hysteria2 endpoint generation
  and all three presence snapshots. The MTProto pool endpoint now rejects a
  missing `domains` field with HTTP 422 instead of accidentally interpreting it
  as an explicit request to clear the pool. Session cookie emission now matches
  Starlette 0.46.2: every response with a non-empty session refreshes the signed
  timestamp and its eight-hour inactivity window; clearing a session expires the
  cookie. A regression test covers read-only refresh and flash consumption. Typed
  browser forms now use a custom FastAPI-compatible extractor: all missing
  required fields are returned in a JSON `detail` array in declaration order;
  Hysteria2 integer parse failures use the Pydantic `int_parsing` shape; scalar
  duplicate keys use the last value as Starlette does; and absent/non-form
  Content-Type is treated as an empty form. MTProto pool keeps its repeated
  `domains` RawForm handling. Path and body validation errors are aggregated in
  FastAPI order; the forced-password middleware is tested to execute before form
  extraction. Expiry dates accept Python's calendar-basic and ISO-week formats
  and are normalized to `YYYY-MM-DD`. Regression tests cover these cases.
  Multipart parsing remains unsupported (no current panel form uploads files).
  Expiry processing mirrors Python's shared transaction boundary for successful
  VPN disables and Hysteria status changes; session kicks occur only after commit.
  Rollback and success-path tests cover this sequence. The web crate includes
  dedicated regression coverage for these transaction and session behaviors.
  Host-agent parity fixes also align `hy2_streams` missing-field
  defaults and Python truthiness for YAML display booleans; dedicated tests cover
  both. MTProto Control API errors now preserve the Python reference's Russian
  messages, HTTP reason phrase fallback and engine error-code handling; invalid
  MTProto action validation also now precedes name validation, matching Python.
  Targeted Rust tests cover missing configuration, socket failure, HTTP errors,
  malformed envelopes, invalid user-list payloads and validation order. A live
  Python↔Rust HTTP differential harness is available as
  `scripts/test-rust-python-differential.sh`; it dynamically covers all FastAPI
  GET/POST routes plus form validation, login, forced-password middleware,
  session-cookie attributes and logout. Latest run: 169/169 cases matched,
  including AWG successful create/disable/enable/delete, one-time config page,
  QR and download flows; Hysteria2 successful and failed session kicks; MTProto
  create/actions/domain/pool; Fail2ban ban/unban success and error paths; SQLite
  trigger failures; exact agent payloads and 35 normalized audit records. The
  Python suite was run with the existing Windows venv: 293 collected, one WSL/bash bootstrap
  test deselected because its Windows-path invocation is incompatible with the
  Windows Python process, 289 passed and 3 skipped. These checks do not establish
  live Telemt API compatibility or authorize a production service switch.

## Remaining migration gates

- Keep the existing operation names and their JSON payload/response shapes.
- Preserve Fail2ban jail/IP validation, status parsing, and `fail2ban-client`
  argv boundaries when extending the Rust adapter.
- Hysteria2 Traffic Stats requests must use only fixed paths, the configured
  Authorization secret, command timeout and endpoint-specific response limits.
- Hysteria2 config changes must preserve the HTTP auth contract, validate only
  supported fields, create a private backup, atomically replace the YAML, and
  restore/restart the previous config on failure. Never run this mutation against
  production as part of local parity testing.
- Telemt Control API requests must use only the configured base URL, fixed
  operation paths, the configured Authorization header, command timeout and a
  1 MiB response bound. Never return the Control API token. Domain changes must
  retain `If-Match` and `reload=drain` semantics; reload polling is capped at
  two seconds.
- The MTProto operations have Rust-side HTTP/host-agent tests and a dedicated
  Python reference suite (`tests/test_mtproto.py`, 77 collected tests). The
  differential fixtures verify panel-side request/response handling and audit
  behavior, but do not connect to a live Telemt instance. Live Control API
  compatibility still needs verification against the supported engine/API
  version before production cutover.
- Keep the current Unix socket path, group ownership, mode `0660`, and request
  timeout behavior until a separately tested deployment change is approved.
- Container packaging is not switched yet: `Dockerfile` and the default Compose
  project still run Python. The WSL environment has no Docker/Podman CLI, so a
  Rust container image cannot be built or smoke-tested here. An opt-in
  `Dockerfile.rust` and isolated `docker-compose.rust.yml` have been added; they
  preserve the Python defaults, non-root UID 10001, supplementary socket group
  10001, read-only root, writable data/audit mounts, no-new-privileges, dropped
  capabilities, bounded `/tmp`, healthcheck and a separate image/project name.
  These files are not yet container-verified or installer-integrated. Keep the
  Python image as the rollback path and do not run both panels against the same
  SQLite database concurrently.
- `panel-web`: Rust web runtime and an expanding Axum route slice. It reads the current panel
  environment variables, opens the existing SQLite database with mode `0600`
  on first creation, applies the current schema/column migrations, and verifies
  or creates password hashes in the exact Python `scrypt$...` storage format.
  It also verifies and emits byte-for-byte compatible Starlette signed session
  cookies, and provides login throttling, password-change and CSRF primitives.
  Minijinja loads the existing 14 templates, renders the login template through
  inheritance, and HTML-escapes untrusted values. Axum 0.8/Tokio routing now
  provides `GET /healthz`, `GET/POST /login`, `GET/POST /password`,
  `GET/POST /settings`, `GET /`, `GET/POST /users`, AWG user lifecycle and
  one-time config delivery routes, `GET/POST /hysteria` overview/user creation,
  Hysteria2 actions/QR and config apply, `GET /services`, `POST /fail2ban`,
  `GET/POST /mtproto`, MTProto user actions/QR and domain/pool updates,
  `GET /backups`, Hysteria2 settings documentation and
  stream views, `POST /logout`, and isolated `POST /authenticate`.
  Login uses
  the existing Python-compatible scrypt verifier, per-source-IP failure limit,
  session-bound CSRF, and the existing Starlette cookie name/signature format.
  A route-level test submits a Python-generated password hash, verifies the
  forced-password redirect and signed session, then changes the password and
  checks the new hash plus `must_change=0`. Forced-password middleware redirects
  protected paths to `/password`. The settings page calls the Rust Unix-socket
  adapter, preserving newline-delimited JSON and the legacy error-object shape,
  with a bounded response and timeout. `POST /hysteria/config` now translates the
  existing form into the `hy2_apply_config` agent payload, omits empty optional
  obfuscation and masquerade values, records successful changes in the audit log,
  and refreshes presence after an accepted apply. `GET /hysteria` loads Hysteria
  users and node parameters, generates client links, adds per-user live state,
  and renders UTC daily/monthly traffic totals plus the last-30-days history
  from SQLite. It refreshes expiry and stale presence before rendering, matching
  the Python route's data flow. Route-level fixtures were added to check
  the operation, boolean/number conversions, masquerade Host rewrite and omission
  of an empty obfuscation password. `/authenticate` enforces loopback and
  Docker bridge `172.16.0.0/12` source restrictions, checks active/non-expired
  Hysteria users, updates `last_used_at`, and preserves the 403-versus-200 JSON
  contract. The executable binds `PANEL_BIND`/`PANEL_PORT`, serves the existing
  CSS asset, runs the expiry and presence workers, and shuts down gracefully on
  Ctrl-C. `POST /fail2ban` now validates the action allowlist and CSRF, forwards
  the request to the host agent's fixed `f2b` operation, records ban/unban
  attempts in the audit log, and returns an operator-facing flash message.
  `GET /services` consumes that flash message after rendering the updated
  Fail2ban snapshot. A mock-agent route test verifies the operation and exact
  action/jail/IP payload. MTProto page and management routes now use the
  Control API as the only source of truth: client links, online state, quota and
  traffic are rendered from the engine snapshot; create, enable/disable, delete,
  secret rotation, domain changes, domain-pool updates and QR delivery are
  forwarded through the existing allowlisted host-agent operations. Domain-pool
  form parsing preserves repeated `domains` fields. Mock-agent tests cover page
  rendering, client lifecycle/domain/pool payloads and QR PNG/no-store behavior.
  The Python/Rust route inventory and page contexts have now been compared. All
  registered Python route paths and HTTP methods have corresponding Axum handlers.
  The parity pass corrected Hysteria2 create/action redirects, UTC-to-local
  timestamps, expiry checks on dashboard/users pages, enabled-only MTProto
  dashboard counts, users-page protocol totals, flash consumption on backups,
  documentation and streams pages, and successful-empty Hysteria2 presence
  snapshots. Invalid numeric path parameters and non-object `/authenticate`
  bodies now retain FastAPI's 422 status class. Runtime configuration now matches
  Python's Unicode character-count rule for `SESSION_SECRET` and whitespace-
  tolerant `AGENT_TIMEOUT` parsing. The main binary uses embedded templates,
  avoiding a build-host absolute-path dependency; IPv6 `PANEL_BIND` values are
  bracketed correctly. A standalone release smoke test passed from outside the
  repository. The workspace was built and tested through the WSL toolchain;
  all 150 workspace tests pass, `cargo fmt --all -- --check` passes,
  and `cargo clippy --workspace --all-targets --all-features -- -D warnings`
  passes. Panel mutations, Hysteria2 endpoint generation and presence sampling
  now treat absent, null, false, zero, empty strings/arrays/objects and truthy
  values like Python's `bool(reply.get("error"))`; Hysteria2 counter baselines
  and daily deltas are committed atomically per snapshot. Integer path parameters
  for AWG/Hysteria2 actions and Hysteria2 QR are now rejected with HTTP 422 before
  authentication checks, matching FastAPI validation order; regression coverage
  includes malformed IDs on unauthenticated requests. Container termination now
  handles SIGTERM as well as SIGINT; the native smoke test exercises SIGTERM.
- Port operations behind a fixed dispatch table; never add shell passthrough or
  caller-controlled executable paths.
- All 22 legacy socket operation names are now present in Rust dispatch. This
  is not yet production parity sign-off: migration/boot-apply edge cases, panel
  integration, and live Telemt contract compatibility still require explicit
  verification. Do not switch `awg-panel-agent.service` until those gates pass
  and rollback is rehearsed.
- Keep SQLite schema and existing data intact. Rust persistence has local tests
  for the current and pre-migration Python schemas, migration columns/indexes,
  existing administrator preservation and new-database file permissions.
- The `panel-web` foundation currently has local tests for fresh schema,
  pre-migration schema upgrade, initial administrator creation, database file
  permissions, configuration defaults, Python-generated scrypt hash
  verification, Starlette cookie compatibility, login throttling, password
  changes, CSRF tokens, template inheritance and HTML escaping. Axum tests cover
  login/password change, settings rendering through a mock Unix agent,
  `/authenticate` source/credential behavior, static CSS, health, Hysteria2
  overview rendering with a mock agent/SQLite traffic rows, Hysteria2 config
  form-to-agent payload translation, Fail2ban action forwarding, and MTProto
  page/management/QR flows. Current workspace verification is 150 Rust tests
  (7 `agent-protocol`, 74 `host-agent`, 6 `panel-core`, 63 `panel-web`), with
  rustfmt and Clippy (`-D warnings`) passing. The Python reference suite ran
  from its existing Windows virtualenv: 293 collected, one WSL/bash bootstrap
  test deselected because the Windows Python process cannot execute that test's
  Windows-path-to-WSL invocation, 289 passed and 3 skipped because OpenSSL is
  unavailable on PATH. The live Python↔Rust differential HTTP harness passes
  169/169 cases, including deterministic expired/future/valid-age session cookies,
  successful and failed Fail2ban ban/unban actions, AWG one-time profile delivery and
  successful/failed stateful operations, Hysteria2 successful/failed kicks and
  trigger-induced SQLite rollback, MTProto stateful operations, password
  validation/change/re-login, Pydantic integer coercion, HTML 404 content types,
  and 35 normalized audit records in identical order and content.
  Session expiry tests use fixed itsdangerous timestamps and verify that expired
  and future cookies are rejected while a 120-second-old cookie remains valid.
  Fail2ban tests cover unavailable-agent and successful responses for both ban
  and unban, exact payloads, flash text and audit events. Password-change tests
  verify that both SQLite hashes accept the replacement
  credential and clear `must_change`. A deterministic Unix-socket mock
  host-agent also verifies AWG create compensation after a trigger-induced
  SQLite insert failure (`create` then compensating `delete`), AWG successful
  create/action payload order, empty public-key rows returning 404 without an
  agent call, Hysteria2 trigger-induced update rollback without audit/agent side
  effects, and Hysteria2 successful session-kick responses.
  The native release build and startup smoke test also pass. Candidate native
  systemd units for the Rust host-agent and panel are now present in
  `host-agent/awg-panel-agent-rust.service` and `deploy/awg-panel-rust.service`;
  `scripts/test-rust-systemd-unit.sh` validates their syntax with
  `systemd-analyze verify` against the locally built binaries. The units are not
  installed or wired into `install.sh`; sandbox behavior, service-user/socket
  permissions and profile-specific writable paths still require staging-host
  verification. These checks do not establish production integration parity.
- Keep Python available for rollback until the Rust agent passes parity tests.

## Test-server staging update — 2026-12-02

The native Rust stack has now been installed beside the existing Python/Docker
panel on the dedicated Ubuntu 24.04 test server. The new
`install-rust-staging.sh` is intentionally separate from `install.sh`: it
creates an isolated `awg-panel-rust` identity, database, agent config, socket,
runtime directories, mock engine adapters, and loopback-only panel port 44091.
It does not stop Python, remove Docker resources, or restart upstream engines.

The source SQLite database was copied with SQLite's online Backup API and
verified independently (`PRAGMA quick_check`, matching row counts for the
administrator, VPN users, Hysteria users, and Hysteria traffic tables). The
Rust panel and agent are active under separate systemd units. The panel runs
unprivileged; the socket is `root:awg-panel-rust` mode `0660`; the panel binds
only to `127.0.0.1:44091`. The staging agent uses synthetic AWG/Hysteria2
fixtures and a Fail2ban mock; Telemt Control API access is disabled. This
validates panel/agent contracts without touching live engine configuration.

Ubuntu 24.04 verification completed against the current working tree:

- `cargo fmt --all -- --check` — pass;
- `cargo test --workspace` — 150 passed (7 protocol, 74 host-agent, 6 core, 63 web);
- `cargo clippy --workspace --all-targets --all-features -- -D warnings` — pass;
- `cargo build --release --workspace` — pass;
- `systemd-analyze verify` for all five production Rust units (panel, agent,
  peers oneshot, backup service and backup timer) — pass;
- Rust panel health, login/CSRF form, static CSS, and anonymous redirect — pass;
- unprivileged Unix-socket protocol checks across settings, AWG, Hysteria2,
  Fail2ban, Telemt-disabled, and backup operations — pass;
- Python/Rust HTTP differential harness — **169/169 passed on Ubuntu**.

A separate temporary Rust host-agent was also configured from a protected copy
of the real engine config, using a separate socket and backup directory. Its
read-only responses were compared with the Python host-agent: AWG status/peers,
Hysteria2 config/stats/streams, Telemt Control API status/users/stats, and
Fail2ban status matched on meaningful fields. Hysteria2 Stats API and streams
responded successfully, Telemt Control API was reachable, and Fail2ban
reported four jails. No state-changing operation was sent; the temporary live
agent and its config were removed after the probe.

The differential harness is now portable: it defaults to the current project
as its Python reference and uses direct local `curl` on Linux; Windows Python
under WSL remains an optional transport. Its Hysteria2 lifecycle fixture now
uses a relative future expiry date, avoiding the expired fixed date that had
caused two false-negative state assertions on 2026-12-02.

Still not production sign-off: live AWG/Hysteria2/Telemt stateful operations,
full engine config-apply/rollback rehearsal,
profile-specific engine installation, and a complete cutover/rollback drill
remain open. The Python panel and host-agent remain available and active.

## Local regression recheck — 2026-12-02

The Rust HTTP layer contained 76 double-encoded UTF-8 string literals in
`crates/panel-web/src/server.rs`. This affected visible Russian text and
flash-message parity. The literals were restored to UTF-8; the Rust source
tree no longer contains the matching mojibake sequences.

The working tree then passed:

- `cargo fmt --all -- --check`;
- `cargo test --workspace` — 150 passed (7 protocol, 74 host-agent, 6
  panel-core, 63 panel-web);
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`;
- `cargo build --release --workspace`;
- Python pytest suite from the existing Windows virtual environment — exit 0;
- Python/Rust HTTP differential harness over the WSL/Windows-Python transport —
  **169/169 passed**.

The clean-install gate remains open; no clean-host installation has yet been
accepted as passed. The production installer (`install-rust-production.sh`)
and `bootstrap.sh` now deploy the native Rust panel and host-agent. The
production installer supports only the `full` profile. Its release archive is
built for Ubuntu 24.04 amd64 with a GLIBC 2.39 maximum requirement; bootstrap
verifies the archive and both binaries before installing them. After the
native panel stage, bootstrap provisions the upstream engines in its subsequent
Hysteria2, Telemt, and related stages. The staging installer remains a separate
test path and is not the production installer.

Remaining production acceptance gates:

- perform and verify the first real clean-host installation, reboot, and
  backup/restore cycle;
- exercise live stateful operations against the upstream engines;
- rehearse the complete engine configuration apply and rollback path;
- measure installed disk footprint and runtime RAM usage on the target host.

Until these gates are completed, the native production deployment path is
implemented but not fully accepted. Do not describe the clean install or full
cutover/rollback as passed.

\n