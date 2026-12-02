# Web-panel migration audit

Read-only inventory of the current Python web runtime. This document is a
compatibility baseline for the Rust web-panel phase; it does not authorize a
runtime switch or any production changes.

## Current implementation

- HTTP framework/runtime: FastAPI 0.115.12 + Uvicorn 0.34.0.
- Templates/static: Jinja2 3.1.6, 14 HTML templates, one shared CSS file.
- Persistence: Python `sqlite3`; database path is `$DATA_DIR/panel.sqlite3`.
- Host operations: `AwgAdapter` sends one JSON request per Unix-socket
  connection to `$AGENT_SOCKET` (default `/run/awg-panel/agent.sock`), with a
  five-second default timeout.
- QR: `qrcode[pil]` generates PNG responses on demand.
- Password hashing: Python `hashlib.scrypt`, `N=16384`, `r=8`, `p=1`, 16-byte
  random salt, default 64-byte derived key. Stored form is
  `scrypt$<base64-salt>$<base64-digest>`.
- Sessions: Starlette `SessionMiddleware`, cookie `awg_panel_session`, signed
  client-side session, eight-hour max age, `SameSite=Strict`, `Secure=false` in
  the current deployment configuration.
- Form protection: session-bound CSRF token on browser POST routes. The
  Hysteria2 `/authenticate` endpoint is an engine callback and intentionally
  does not use browser session/CSRF.

## HTTP route contract

There are 31 registered routes. Preserve methods, paths, status codes, response
content types, redirects and security gates:

| Area | Routes |
| --- | --- |
| Health/auth | `GET /healthz`, `GET/POST /login`, `POST /logout` |
| Password/settings | `GET/POST /settings`, `GET/POST /password` |
| Overview/users | `GET /`, `GET /users`, `POST /users`, `GET /users/config`, `GET /users/config/download`, `GET /users/config/qr`, `POST /users/{user_id}/{action}` |
| Hysteria2 | `GET /hysteria`, `GET /docs/hysteria2-settings`, `GET /hysteria/streams`, `POST /hysteria/config`, `POST /hysteria`, `POST /hysteria/{user_id}/{action}`, `GET /hysteria/{user_id}/qr`, `POST /authenticate` |
| MTProto | `GET /mtproto`, `POST /mtproto`, `POST /mtproto/{name}/{action}`, `POST /mtproto/domain`, `POST /mtproto/pool`, `GET /mtproto/{name}/qr` |
| Node services/backups | `GET /services`, `POST /fail2ban`, `GET /backups` |

`/authenticate` is a separate upstream contract: accept only local Hysteria2
source addresses, look up an active/non-expired password, update
`hysteria_user.last_used_at`, and return the expected JSON/status combination.
Non-local requests are rejected with HTTP 403; invalid credentials return
`{"ok": false}` with HTTP 200.

## SQLite contract

Six tables and four indexes are created by `app/db.py`:

| Table | Purpose / important columns |
| --- | --- |
| `administrator` | Singleton `id=1`, login, `password_hash`, `created_at`, `must_change` |
| `login_attempt` | Source IP, timestamp, success flag; indexed by `(source_ip, attempted_at)` |
| `vpn_user` | AWG username/status/expiry/created time, `public_key`, `address`; partial unique index on non-null public key |
| `hysteria_user` | Username, plaintext Hysteria auth password, status/expiry/created/last-used; unique password index |
| `hy2_traffic_state` | Last tx/rx sample, sample time, Hysteria process start time |
| `hy2_traffic_daily` | UTC day/name tx/rx aggregate; primary key `(day, name)` and index `(name, day)` |

Startup migrations add `hy2_traffic_state.server_started_at`,
`vpn_user.public_key`, `vpn_user.address`, and `administrator.must_change` when
missing. Existing administrators receive `must_change=0` during upgrade;
first-run administrator creation sets it to `1`. Preserve these semantics and
the existing database without destructive rebuilds.

Database file creation uses mode `0600`; connections enable foreign keys. The
current schema has no declared foreign-key relationships. Traffic snapshots
establish an initial baseline, add only positive counter deltas, and treat a
changed Hysteria process start time as a process reset.

## Authentication and security behavior

- Login is rate-limited per source IP: fewer than five failed attempts in the
  preceding 15 minutes are allowed. Every attempt, successful or not, is stored.
- Successful login clears the old session and creates `admin_id`, `csrf`, and
  `force_password` session values.
- A forced-password-change middleware redirects every authenticated route
  except `/password`, `/static`, `/logout`, and `/favicon.ico`.
- Password changes require the current password, a new password of at least 12
  characters, and a different value; successful change clears the session.
- Every browser POST validates the CSRF token. Keep `/authenticate` outside this
  browser flow but retain its local-source restriction.
- Audit events are part of behavior: login, password, user lifecycle, Hysteria2
  and MTProto actions, auth callbacks, and Fail2ban actions.

## Background work and shared state

- Startup initializes the database, expires users, and takes an initial node
  presence sample.
- Expiry worker runs every 60 seconds and disables expired AWG peers.
- Presence worker runs every 30 seconds, sampling AWG peers, Hysteria2 traffic
  stats and Telemt user connections. It records Hysteria2 traffic deltas in
  SQLite.
- Presence is an in-memory cache shared by page handlers. A Rust implementation
  needs an explicit shared-state owner and must not let concurrent page refreshes
  race with or duplicate background samples.
- Host-agent requests are synchronous today. In an async Rust server, blocking
  Unix-socket and SQLite work must not block the Tokio executor.

## Template and response details

- The 14 templates use inheritance (`base.html` -> `layout.html` -> page
  templates), standard conditionals/loops, and ordinary filters such as
  `length`. No custom Jinja extensions were found in the initial scan.
- Preserve the one-time AWG config stored in the signed session and consumed by
  `/users/config/download`; `/users/config/qr` renders the same session value.
- Hysteria2 and MTProto QR routes return PNG with `Cache-Control: no-store`.
- Form actions mostly use POST/303/GET navigation. Error responses include
  explicit 400, 403, 404, 401 and 303 behavior; do not normalize them into one
  generic response.

## Rust web-runtime implementation decisions

1. HTTP/runtime: Axum + Tokio, with explicit request/body limits and graceful
   shutdown.
2. Templates: Minijinja 3.1 is selected. The Rust loader parses all 14 existing
   HTML templates, renders the login template through `base.html` inheritance,
   and applies HTML autoescaping. All 14 templates are embedded in the release
   binary, so production does not depend on the build machine's source path.
3. SQLite: use a Rust SQLite driver against the existing file and test upgrades
   from representative old schemas. Do not introduce a new schema or data copy.
4. Passwords: verify existing `scrypt$...` hashes with identical parameters;
   do not silently rehash or reset credentials during migration.
5. Sessions: preserve Starlette-compatible signed cookies. The Rust
   `SessionCodec` now matches a fixed Python `TimestampSigner` fixture byte for
   byte and verifies Python-created cookies, including the eight-hour age
   window. Do not change the cookie name or signing derivation during cutover.
6. QR: preserve PNG response behavior or deliberately update the UI to SVG;
   do not add a large image stack without measuring its effect on the target
   binary and disk footprint.
7. Background services: define cancellation, locking and restart behavior for
   expiry/presence workers before wiring them into the server lifecycle.

## Acceptance gates

- Route-by-route tests against the Python implementation for auth, redirects,
  status codes, form validation, content types and response bodies.
- SQLite fixture tests for current and pre-migration schemas, including
  `must_change` and Hysteria2 traffic history.
- Password hash verification fixtures generated by the current Python code.
- Session/CSRF tests, including forced password change and login throttling.
- `/authenticate` source validation and response contract tests.
- Background expiry/presence tests with fake host-agent responses and a
  controllable clock.
- Latest full Python reference suite run with an explicit clean `--basetemp`
  reports 307 passed, 3 skipped and 1 warning. The three skips are Windows runs
  of OpenSSL-dependent tests because OpenSSL is not on the Windows PATH; the
  Rust CLI backup smoke test ran under WSL and passed. Production cutover
  requires a separate maintenance window and rollback plan.

## Current Rust parity audit — 2026-12-01

- The registered Python route paths and HTTP methods have been manually checked
  against the Axum router; no missing route handler was found. This is an
  inventory audit, not yet a route-by-route differential test against a running
  Python server.
- The page-context audit corrected Hysteria2 redirect targets and local-time
  timestamps, expiry checks on dashboard/users pages, enabled-only MTProto
  dashboard presence, users-page protocol summaries, and flash consumption on
  backups/documentation/streams pages. Successful empty Hysteria2 samples now
  replace the previous client cache rather than leaving stale users visible.
  Expiry handling now interprets the host-agent `error` value using Python-like
  truthiness, including explicit `null`, `false` and empty-string success values.
  The same check is now used by AWG peer create/actions, Hysteria2 config apply
  and session kick, Fail2ban actions, and MTProto create/action/domain/pool
  handlers. Previously those handlers treated only string-valued `error` fields
  as failures; truthy JSON booleans, numbers, arrays or objects could be
  misclassified as success. Regression assertions cover string, boolean and
  null error values. Presence sampling now applies the same Python truthiness
  rules to AWG, Hysteria2 and MTProto snapshots, preserving last-good caches on
  any truthy error value. Hysteria2 endpoint/link generation also uses this
  rule, so explicit false/empty error fields do not suppress valid links.
  The MTProto pool form now returns HTTP 422 when the required `domains` field
  is absent (or the required CSRF field is missing), rather than treating a
  malformed request as an explicit empty pool and clearing configured domains.
  Integer path parameters for AWG/Hysteria2 actions and Hysteria2 QR are now
  validated before endpoint authentication checks, matching FastAPI's request
  validation order; regression coverage includes unauthenticated malformed IDs.
  Hysteria2 `quic_max_incoming_streams` form parsing now accepts signed integers
  before forwarding them to the host-agent's 8..65535 range validator. This keeps
  negative integer submissions on the Python behavior path (agent rejection and
  flash redirect) instead of prematurely returning a framework-level 422.
  Integer path and form validation errors are aggregated into one `detail` array
  in path-before-body order, matching FastAPI's dependency validation. The forced
  password middleware is also verified to run before form validation, while
  unauthenticated requests without malformed middleware state still receive
  FastAPI-style request validation before the endpoint's session check.
  Expiry-date parsing now accepts Python `date.fromisoformat()` calendar-basic
  and ISO-week forms as well as `YYYY-MM-DD`, then stores the canonical
  `YYYY-MM-DD` value. Mixed week-date separator forms and invalid week 53 are
  rejected. Tests cover normalization and invalid variants.
  Hysteria2 traffic state and daily aggregates are written in one SQLite
  transaction per successful snapshot, so a partial write cannot advance the
  baseline without its corresponding daily delta.
  Expiry processing now mirrors Python's database boundary: successful VPN
  disable operations are collected first, then all corresponding VPN status
  updates and expired Hysteria status updates commit in one SQLite transaction;
  Hysteria session kicks happen only after commit. A trigger-induced DB failure
  test verifies rollback of both protocol tables, and a success test verifies
  the `disable` then `hy2_kick` agent sequence.
  Host-agent response parity audit found two edge-case differences and fixed
  them: `hy2_streams` now treats a missing `streams` key as an empty list (while
  still rejecting a present non-array value), and YAML boolean display now uses
  Python truthiness for strings, numbers, sequences and mappings rather than
  accepting only native YAML booleans. Dedicated regression tests cover both.
- Numeric path validation and `/authenticate` body-object validation preserve
  FastAPI's HTTP 422 status class. CSRF, session signing, local-source checks,
  QR no-store headers, and one-time config delivery have targeted Rust tests.
- Session response handling now matches Starlette 0.46.2: every response with a
  non-empty session re-signs it and refreshes the eight-hour inactivity window;
  clearing a previously non-empty session emits the same expired-cookie shape.
  The live Python↔Rust HTTP differential harness covers login and forced-password
  middleware cookie behavior.
- Typed browser POST routes now use a custom `FastApiForm<T>` extractor instead
  of Axum's plain-text `Form<T>` rejection. It returns HTTP 422 with a JSON
  `detail` array, reports every missing required field in declaration order,
  preserves optional defaults, parses the Hysteria2 integer field with an
  `int_parsing` detail, treats non-form content types as an empty form, and uses
  the last occurrence for repeated scalar keys like Starlette `FormData.get()`.
  MTProto pool remains on `RawForm` because `domains` is intentionally repeated.
  HTTP tests cover multi-field missing errors, invalid integer plus missing CSRF,
  absent/non-form Content-Type, and repeated scalar values. Multipart parsing and
  file uploads are not implemented; no current browser form in this panel uploads
  files, but multipart requests are not yet fully equivalent to FastAPI.
- Runtime template loading was removed from the production path: all 14 HTML
  templates and the stylesheet are embedded in the binary. The release smoke
  test passed from a temporary directory outside the repository, including
  health, login-template rendering, CSS delivery and graceful shutdown.
- Current Rust workspace verification: 150 tests (7 `agent-protocol`, 74
  `host-agent`, 6 `panel-core`, 63 `panel-web`); rustfmt check, Clippy
  (`-D warnings`), `git diff --check`, release build and native startup smoke
  pass. Python syntax compilation passes. The latest full Python pytest run
  with an explicit clean `--basetemp` reports 307 passed, 3 skipped and 1 warning.
  The three skips are Windows runs of OpenSSL-dependent tests because OpenSSL is
  absent from the Windows PATH; the Rust CLI backup smoke test ran under WSL and
  passed.
  The live Python↔Rust differential HTTP harness passed 169/169 cases, including
  AWG successful create/disable/enable/delete, one-time config page/QR/download,
  empty-public-key rejection without an agent call, Hysteria2 successful and
  failed kicks, trigger-induced rollback, MTProto/Fail2ban ban/unban stateful actions,
  password validation/change and re-login, Pydantic `quic_max_incoming_streams`
  coercion variants, HTML 404 response parity and normalized audit-log comparison
  (35/35 records match in order and fields). Password-change DB hashes were
  verified with the Python reference verifier and both `must_change` flags are
  clear. The Unix-socket mock host-agent verifies AWG create compensation after
  a trigger-aborted SQLite insert (`create` then `delete`), successful AWG agent
  payload order, and Hysteria2 trigger-aborted mutation returning HTTP 500 with
  no DB change, audit record or host-agent side effect. Hysteria2 insert
  constraint failures also preserve the Python legacy flash mapping.
- The release binary, native startup smoke test, and production-native
  systemd installer/bootstrap are implemented locally and have focused test
  coverage. The native path targets Ubuntu 24.04 amd64; the installer currently
  accepts only the `full` profile. Rust container packaging is not a production
  deployment path and is not an acceptance gate; the optional Rust Docker files
  remain separate from the native systemd path.
- Remaining acceptance gates are the first real clean Ubuntu 24.04 host install,
  reboot and restore; live Telemt Control API and engine compatibility; full
  backup/restore rehearsal; stateful route coverage including remaining route
  branches, controlled-clock expiry and audit-event parity; browser visual
  parity; engine rollback rehearsal; and RAM/disk resource measurements.
  These gates have not been declared passed. The currently running production
  services and configuration were not changed.

## Ubuntu staging run — 2026-12-02

The same portable differential harness was executed on the Ubuntu 24.04 test
server against the current project tree and release binary: **169/169 passed**.
The harness no longer assumes the obsolete sibling `proxy` repository or
requires WSL when run with Linux Python; Windows Python under WSL remains an
optional transport. The Hysteria lifecycle fixture now computes a future
expiry date relative to the run date, preventing a fixed-date test fixture
from being expired during later runs.
