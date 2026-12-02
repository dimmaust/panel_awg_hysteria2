#!/usr/bin/env python3
"""Compare selected live HTTP contracts from the Python reference and Rust panel.

Run with the project's Python environment while the Rust panel is listening on
--rust-url. Windows Python under WSL is supported as an optional transport; on
Linux, curl is invoked directly. The Python reference is imported read-only.
"""

from __future__ import annotations

import argparse
import base64
import json
import re
import sqlite3
import subprocess
import sys
import tempfile
import time
from datetime import date, timedelta
from pathlib import Path
from urllib.parse import urlencode

import itsdangerous

from fastapi.testclient import TestClient


SECRET = "0123456789abcdef0123456789abcdef"
PASSWORD = "temporary-smoke-password"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--python-root", required=True, type=Path)
    parser.add_argument("--rust-url", required=True)
    parser.add_argument("--rust-wsl-root")
    parser.add_argument("--rust-db", required=True, type=Path)
    args = parser.parse_args()

    sys.path.insert(0, str(args.python_root))
    from app import main as app_main
    from app.config import Settings
    from app.main import create_app
    from app.security import verify_password
    from fastapi.routing import APIRoute

    def rust_request(method: str, path: str, headers: dict[str, str], body: bytes | None):
        command = [
            "curl",
            "--silent",
            "--show-error",
            "--max-time",
            "5",
            "--dump-header",
            "-",
            "--output",
            "-",
            "--write-out",
            "__META__%{http_code}",
            "-X",
            method,
        ]
        if args.rust_wsl_root:
            command = [
                "wsl.exe",
                "--cd",
                args.rust_wsl_root,
                "--",
                *command,
            ]
        for key, value in headers.items():
            command.extend(["-H", f"{key}: {value}"])
        if body is not None:
            command.extend(["--data-binary", "@-"])
        command.append(args.rust_url.rstrip("/") + path)
        completed = subprocess.run(
            command,
            input=body,
            capture_output=True,
            check=False,
        )
        if completed.returncode:
            raise RuntimeError(
                f"Rust curl failed for {method} {path}: "
                f"{completed.stderr.decode(errors='replace')}"
            )
        output = completed.stdout
        separator = b"\r\n\r\n"
        if separator not in output:
            raise RuntimeError(f"Rust response has no HTTP header boundary: {output!r}")
        header_bytes, remainder = output.split(separator, 1)
        body_bytes, meta = remainder.rsplit(b"__META__", 1)
        status_text = meta.decode(errors="replace")
        response_headers: dict[str, str] = {}
        for line in header_bytes.decode("iso-8859-1").splitlines()[1:]:
            if ":" in line:
                key, value = line.split(":", 1)
                response_headers[key.strip().lower()] = value.strip()
        content_type = response_headers.get("content-type", "")

        class RustResponse:
            status_code = int(status_text)
            headers = response_headers
            content = body_bytes
            text = body_bytes.decode("utf-8", errors="replace")

            def json(self):
                return json.loads(self.text)

        return RustResponse()

    cases = [
        ("healthz", "GET", "/healthz", {}, None),
        (
            "mtproto-empty-form",
            "POST",
            "/mtproto",
            {"content-type": "application/x-www-form-urlencoded"},
            b"",
        ),
        (
            "mtproto-json-is-not-form",
            "POST",
            "/mtproto",
            {"content-type": "application/json"},
            b"name=present&csrf_token=present",
        ),
        (
            "hy2-invalid-integer-and-missing-csrf",
            "POST",
            "/hysteria/config",
            {"content-type": "application/x-www-form-urlencoded"},
            b"quic_max_incoming_streams=not-an-int",
        ),
        (
            "hy2-invalid-path-and-missing-csrf",
            "POST",
            "/hysteria/not-an-id/enable",
            {"content-type": "application/x-www-form-urlencoded"},
            b"",
        ),
        (
            "awg-invalid-path-and-missing-csrf",
            "POST",
            "/users/not-an-id/enable",
            {"content-type": "application/x-www-form-urlencoded"},
            b"",
        ),
        (
            "authenticate-non-object-json",
            "POST",
            "/authenticate",
            {"content-type": "application/json"},
            b"[]",
        ),
        (
            "authenticate-empty-object",
            "POST",
            "/authenticate",
            {"content-type": "application/json"},
            b"{}",
        ),
        ("protected-users-redirect", "GET", "/users", {}, None),
        (
            "logout-missing-csrf",
            "POST",
            "/logout",
            {"content-type": "application/x-www-form-urlencoded"},
            b"",
        ),
        (
            "fail2ban-missing-fields",
            "POST",
            "/fail2ban",
            {"content-type": "application/x-www-form-urlencoded"},
            b"",
        ),
        (
            "mtproto-pool-missing-fields",
            "POST",
            "/mtproto/pool",
            {"content-type": "application/x-www-form-urlencoded"},
            b"",
        ),
        ("static-css", "GET", "/static/styles.css", {}, None),
    ]
    # Pydantic's int parser accepts several textual forms that Rust's i64::parse
    # does not. Keep these as real HTTP form requests to test the framework
    # contract rather than a local parser approximation.
    for label, value in (
        ("whitespace", " 1"),
        ("leading-plus", "+1"),
        ("negative", "-1"),
        ("leading-zero", "01"),
        ("underscore", "1_0"),
        ("u64-overflow", "9223372036854775808"),
        ("empty", ""),
        ("decimal-integral", "1.0"),
        ("decimal-fraction", "1.5"),
        ("exponent", "1e2"),
        ("malformed-underscore", "1__0"),
        ("python-bigint", "999999999999999999999999999999999999999999"),
    ):
        cases.append((
            f"hy2-integer-{label}",
            "POST",
            "/hysteria/config",
            {"content-type": "application/x-www-form-urlencoded"},
            urlencode({"quic_max_incoming_streams": value, "csrf_token": "fixture"}).encode(),
        ))

    failures: list[str] = []
    with tempfile.TemporaryDirectory(prefix="awg-python-reference-", ignore_cleanup_errors=True) as temp:
        root = Path(temp)
        settings = Settings(
            database_path=root / "panel.sqlite3",
            session_secret=SECRET,
            admin_login="smoke-admin",
            admin_password=PASSWORD,
            agent_socket=root / "missing-agent.sock",
            agent_timeout=1,
            audit_log=str(root / "python-audit.log"),
        )
        app = create_app(settings)
        with TestClient(app, client=("127.0.0.1", 45678)) as python_client:
            expanded_cases = list(cases)
            known = {(method, path) for _, method, path, _, _ in expanded_cases}
            for route in app.routes:
                if not isinstance(route, APIRoute):
                    continue
                path = route.path
                for parameter in route.dependant.path_params:
                    replacement = "not-an-id" if parameter.name == "user_id" else "fixture-user"
                    path = path.replace("{" + parameter.name + "}", replacement)
                for method in sorted(route.methods or set()):
                    if method not in {"GET", "POST"} or (method, path) in known:
                        continue
                    headers = (
                        {"content-type": "application/x-www-form-urlencoded"}
                        if method == "POST" and path != "/authenticate"
                        else {}
                    )
                    body = b"" if method == "POST" and path != "/authenticate" else None
                    expanded_cases.append(
                        (f"route-contract-{method.lower()}-{route.path}", method, path, headers, body)
                    )
                    known.add((method, path))

            for name, method, path, headers, body in expanded_cases:
                py_response = python_client.request(
                    method, path, headers=headers, content=body, follow_redirects=False
                )
                rs_response = rust_request(method, path, headers, body)
                mismatch: list[str] = []
                if py_response.status_code != rs_response.status_code:
                    mismatch.append(
                        f"status Python={py_response.status_code} Rust={rs_response.status_code}"
                    )
                py_location = py_response.headers.get("location")
                rs_location = rs_response.headers.get("location")
                if py_location != rs_location:
                    mismatch.append(f"location Python={py_location!r} Rust={rs_location!r}")
                py_type = py_response.headers.get("content-type", "").split(";", 1)[0]
                rs_type = rs_response.headers.get("content-type", "").split(";", 1)[0]
                if py_type != rs_type:
                    mismatch.append(f"content-type Python={py_type!r} Rust={rs_type!r}")
                if "json" in py_type or "json" in rs_type:
                    try:
                        py_body = py_response.json()
                    except ValueError:
                        py_body = py_response.text
                    try:
                        rs_body = rs_response.json()
                    except ValueError:
                        rs_body = rs_response.text
                    if py_body != rs_body:
                        mismatch.append(
                            "body differs\n"
                            f"    Python: {json.dumps(py_body, ensure_ascii=False, sort_keys=True)}\n"
                            f"    Rust:   {json.dumps(rs_body, ensure_ascii=False, sort_keys=True)}"
                        )
                elif path == "/static/styles.css" and py_response.content != rs_response.content:
                    mismatch.append(
                        f"CSS bytes differ (Python={len(py_response.content)}, Rust={len(rs_response.content)})"
                    )
                if mismatch:
                    failures.append(f"{name}: " + "; ".join(mismatch))
                    print(f"FAIL {name}")
                    for item in mismatch:
                        print(f"  {item}")
                else:
                    print(f"PASS {name} ({py_response.status_code})")

            def compare_flow(name: str, py_response, rs_response) -> None:
                mismatch: list[str] = []
                if py_response.status_code != rs_response.status_code:
                    mismatch.append(
                        f"status Python={py_response.status_code} Rust={rs_response.status_code}"
                    )
                if py_response.headers.get("location") != rs_response.headers.get("location"):
                    mismatch.append(
                        f"location Python={py_response.headers.get('location')!r} "
                        f"Rust={rs_response.headers.get('location')!r}"
                    )
                py_type = py_response.headers.get("content-type", "").split(";", 1)[0]
                rs_type = rs_response.headers.get("content-type", "").split(";", 1)[0]
                if py_type != rs_type:
                    mismatch.append(f"content-type Python={py_type!r} Rust={rs_type!r}")
                py_cookie = py_response.headers.get("set-cookie")
                rs_cookie = rs_response.headers.get("set-cookie")
                if bool(py_cookie) != bool(rs_cookie):
                    mismatch.append(
                        f"Set-Cookie presence Python={bool(py_cookie)} Rust={bool(rs_cookie)}"
                    )
                if py_cookie and rs_cookie:
                    py_attributes = sorted(part.strip().lower() for part in py_cookie.split(";")[1:])
                    rs_attributes = sorted(part.strip().lower() for part in rs_cookie.split(";")[1:])
                    if py_attributes != rs_attributes:
                        mismatch.append(
                            f"Set-Cookie attributes Python={py_attributes!r} Rust={rs_attributes!r}"
                        )
                if mismatch:
                    failures.append(f"{name}: " + "; ".join(mismatch))
                    print(f"FAIL {name}: " + "; ".join(mismatch))
                else:
                    print(f"PASS {name} ({py_response.status_code})")

            def csrf_from_html(content: str) -> str:
                match = re.search(r'name="csrf_token"\s+value="([^"]+)"', content)
                if not match:
                    raise RuntimeError("Could not extract csrf_token from rendered form")
                return match.group(1)

            def rust_cookie(response) -> str:
                value = response.headers.get("set-cookie")
                if not value:
                    raise RuntimeError("Rust response did not issue the expected session cookie")
                return value.split(";", 1)[0]

            # Starlette signs base64-encoded JSON with itsdangerous' default
            # TimestampSigner. Freeze its timestamp to test expiry without waiting.
            class FixedTimestampSigner(itsdangerous.TimestampSigner):
                def __init__(self, secret_key: str, timestamp: int):
                    super().__init__(secret_key)
                    self.timestamp = timestamp

                def get_timestamp(self) -> int:
                    return self.timestamp

            def signed_session(timestamp: int) -> str:
                payload = base64.b64encode(
                    json.dumps({"admin_id": 1, "csrf": "clock-fixture"}).encode("utf-8")
                )
                return FixedTimestampSigner(SECRET, timestamp).sign(payload).decode("utf-8")

            now = int(time.time())
            for label, timestamp, expected_status in (
                ("expired", now - 8 * 60 * 60 - 60, 303),
                ("future", now + 60, 303),
                ("valid-aged", now - 120, 200),
            ):
                cookie = f"awg_panel_session={signed_session(timestamp)}"
                with TestClient(app, client=("127.0.0.1", 45679)) as isolated_client:
                    py_session = isolated_client.get("/users", headers={"cookie": cookie}, follow_redirects=False)
                rs_session = rust_request("GET", "/users", {"cookie": cookie}, None)
                compare_flow(f"session-{label}-cookie", py_session, rs_session)
                if py_session.status_code != expected_status or rs_session.status_code != expected_status:
                    failures.append(
                        f"session-{label}-cookie: expected {expected_status}, "
                        f"Python={py_session.status_code}, Rust={rs_session.status_code}"
                    )
                    print(f"FAIL session-{label}-cookie")

            py_login_page = python_client.get("/login")
            rs_login_page = rust_request("GET", "/login", {}, None)
            compare_flow("login-page-session-cookie", py_login_page, rs_login_page)
            py_login_csrf = csrf_from_html(py_login_page.text)
            rs_login_csrf = csrf_from_html(rs_login_page.text)
            rs_cookie = rust_cookie(rs_login_page)

            login_form = {
                "login": "smoke-admin",
                "password": PASSWORD,
                "csrf_token": py_login_csrf,
            }
            py_login = python_client.post("/login", data=login_form, follow_redirects=False)
            rs_login = rust_request(
                "POST",
                "/login",
                {
                    "content-type": "application/x-www-form-urlencoded",
                    "cookie": rs_cookie,
                },
                urlencode({**login_form, "csrf_token": rs_login_csrf}).encode(),
            )
            compare_flow("first-login", py_login, rs_login)
            rs_cookie = rust_cookie(rs_login)

            py_password_page = python_client.get("/password")
            rs_password_page = rust_request("GET", "/password", {"cookie": rs_cookie}, None)
            compare_flow("forced-password-page", py_password_page, rs_password_page)
            py_password_csrf = csrf_from_html(py_password_page.text)
            rs_password_csrf = csrf_from_html(rs_password_page.text)
            rs_cookie = rust_cookie(rs_password_page)
            py_protected = python_client.get("/users", follow_redirects=False)
            rs_protected = rust_request("GET", "/users", {"cookie": rs_cookie}, None)
            compare_flow("forced-password-gate", py_protected, rs_protected)

            py_logout = python_client.post(
                "/logout",
                data={"csrf_token": py_password_csrf},
                follow_redirects=False,
            )
            rs_logout = rust_request(
                "POST",
                "/logout",
                {
                    "content-type": "application/x-www-form-urlencoded",
                    "cookie": rs_cookie,
                },
                urlencode({"csrf_token": rs_password_csrf}).encode(),
            )
            compare_flow("logout-session-expiry", py_logout, rs_logout)

            # Disable the first-login gate in both isolated test databases and
            # compare authenticated page handlers with an otherwise empty node.
            with sqlite3.connect(settings.database_path) as connection:
                connection.execute("UPDATE administrator SET must_change=0 WHERE id=1")
            with sqlite3.connect(args.rust_db) as connection:
                connection.execute("UPDATE administrator SET must_change=0 WHERE id=1")

            py_login_page = python_client.get("/login")
            rs_login_page = rust_request("GET", "/login", {}, None)
            py_login_csrf = csrf_from_html(py_login_page.text)
            rs_login_csrf = csrf_from_html(rs_login_page.text)
            rs_cookie = rust_cookie(rs_login_page)
            py_login = python_client.post(
                "/login",
                data={
                    "login": "smoke-admin",
                    "password": PASSWORD,
                    "csrf_token": py_login_csrf,
                },
                follow_redirects=False,
            )
            rs_login = rust_request(
                "POST",
                "/login",
                {
                    "content-type": "application/x-www-form-urlencoded",
                    "cookie": rs_cookie,
                },
                urlencode(
                    {
                        "login": "smoke-admin",
                        "password": PASSWORD,
                        "csrf_token": rs_login_csrf,
                    }
                ).encode(),
            )
            compare_flow("normal-login-after-first-login", py_login, rs_login)
            rs_cookie = rust_cookie(rs_login)

            for path in (
                "/",
                "/users",
                "/users/config",
                "/hysteria",
                "/mtproto",
                "/services",
                "/backups",
                "/settings",
                "/password",
                "/docs/hysteria2-settings",
                "/hysteria/streams",
            ):
                py_page = python_client.get(path, follow_redirects=False)
                rs_page = rust_request("GET", path, {"cookie": rs_cookie}, None)
                compare_flow(f"authenticated-page-{path}", py_page, rs_page)

            py_hy2_page = python_client.get("/hysteria")
            rs_hy2_page = rust_request("GET", "/hysteria", {"cookie": rs_cookie}, None)
            hy2_csrf_py = csrf_from_html(py_hy2_page.text)
            hy2_csrf_rs = csrf_from_html(rs_hy2_page.text)
            rs_cookie = rust_cookie(rs_hy2_page)

            def create_hy2(name: str, password: str, expiry: str, label: str) -> None:
                nonlocal rs_cookie
                form_py = {
                    "name": name,
                    "password": password,
                    "expires_at": expiry,
                    "csrf_token": hy2_csrf_py,
                }
                form_rs = {**form_py, "csrf_token": hy2_csrf_rs}
                py_response = python_client.post(
                    "/hysteria", data=form_py, follow_redirects=False
                )
                rs_response = rust_request(
                    "POST",
                    "/hysteria",
                    {
                        "content-type": "application/x-www-form-urlencoded",
                        "cookie": rs_cookie,
                    },
                    urlencode(form_rs, doseq=True).encode(),
                )
                compare_flow(label, py_response, rs_response)
                rs_cookie = rust_cookie(rs_response)

            future_expiry = (date.today() + timedelta(days=30)).strftime("%Y%m%d")
            create_hy2("diff-hy2", "", future_expiry, "hysteria-create-generated-password")
            create_hy2(
                "diff-explicit",
                "explicit-pass-1234",
                "",
                "hysteria-create-explicit-password",
            )
            create_hy2(
                "diff-hy2",
                "another-explicit-password",
                "",
                "hysteria-reject-duplicate-name",
            )
            py_flash_page = python_client.get("/hysteria")
            rs_flash_page = rust_request("GET", "/hysteria", {"cookie": rs_cookie}, None)
            compare_flow("hysteria-duplicate-name-flash", py_flash_page, rs_flash_page)
            if "Имя diff-hy2 уже занято" not in py_flash_page.text or "Имя diff-hy2 уже занято" not in rs_flash_page.text:
                failures.append("hysteria-duplicate-name-flash: expected duplicate-name flash missing")
                print("FAIL hysteria-duplicate-name-flash: expected duplicate-name flash missing")
            rs_cookie = rust_cookie(rs_flash_page)
            create_hy2(
                "diff-duplicate-password",
                "explicit-pass-1234",
                "",
                "hysteria-reject-duplicate-password",
            )
            create_hy2("bad name", "", "", "hysteria-reject-invalid-name")
            create_hy2("diff-invalid-date", "", "2026-02-30", "hysteria-reject-invalid-date")

            # Python maps every sqlite3.IntegrityError raised by the insert to
            # the duplicate-password message. Exercise a trigger-originated
            # constraint too; the Rust route must not leak a different DB error.
            for database in (settings.database_path, args.rust_db):
                with sqlite3.connect(database) as connection:
                    connection.execute("""CREATE TRIGGER fail_hy2_create_integrity
                        BEFORE INSERT ON hysteria_user WHEN NEW.name='diff-hy2-integrity'
                        BEGIN SELECT RAISE(ABORT, 'fixture hy2 integrity constraint'); END""")
            create_hy2(
                "diff-hy2-integrity",
                "integrity-pass-1234",
                "",
                "hysteria-insert-integrity-error",
            )
            py_integrity_flash = python_client.get("/hysteria")
            rs_integrity_flash = rust_request("GET", "/hysteria", {"cookie": rs_cookie}, None)
            compare_flow("hysteria-insert-integrity-error-flash", py_integrity_flash, rs_integrity_flash)
            integrity_message = "Такая ссылка уже есть — пароль повторяется с другим клиентом."
            if integrity_message not in py_integrity_flash.text or integrity_message not in rs_integrity_flash.text:
                failures.append("hysteria-insert-integrity-error-flash: Python/Rust IntegrityError mapping differs")
                print("FAIL hysteria-insert-integrity-error-flash")
            else:
                print("PASS hysteria-insert-integrity-error-flash (trigger constraint maps to legacy message)")
            rs_cookie = rust_cookie(rs_integrity_flash)

            def hy2_rows(database: Path):
                connection = sqlite3.connect(database)
                try:
                    return connection.execute(
                        "SELECT name,password,status,expires_at FROM hysteria_user ORDER BY name"
                    ).fetchall()
                finally:
                    connection.close()

            py_rows = hy2_rows(settings.database_path)
            rs_rows = hy2_rows(args.rust_db)
            py_summary = [(name, status, expiry) for name, _password, status, expiry in py_rows]
            rs_summary = [(name, status, expiry) for name, _password, status, expiry in rs_rows]
            if py_summary != rs_summary:
                failures.append(
                    f"hysteria-sqlite-state: Python={py_summary!r} Rust={rs_summary!r}"
                )
                print(f"FAIL hysteria-sqlite-state: Python={py_summary!r} Rust={rs_summary!r}")
            else:
                print("PASS hysteria-sqlite-state")
            for name, password, _status, _expiry in py_rows + rs_rows:
                if name == "diff-hy2" and (len(password) != 20 or any(ch not in "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789" for ch in password)):
                    failures.append(f"hysteria-generated-password: invalid password generated by {name}")
                    print("FAIL hysteria-generated-password")
                    break

            py_users_page = python_client.get("/users")
            rs_users_page = rust_request("GET", "/users", {"cookie": rs_cookie}, None)
            users_csrf_py = csrf_from_html(py_users_page.text)
            users_csrf_rs = csrf_from_html(rs_users_page.text)
            rs_cookie = rust_cookie(rs_users_page)

            py_awg_create = python_client.post(
                "/users",
                data={"name": "diff-awg-new", "expires_at": "", "csrf_token": users_csrf_py},
                follow_redirects=False,
            )
            rs_awg_create = rust_request(
                "POST",
                "/users",
                {
                    "content-type": "application/x-www-form-urlencoded",
                    "cookie": rs_cookie,
                },
                urlencode(
                    {"name": "diff-awg-new", "expires_at": "", "csrf_token": users_csrf_rs}
                ).encode(),
            )
            compare_flow("awg-create-agent-unavailable", py_awg_create, rs_awg_create)
            rs_cookie = rust_cookie(rs_awg_create)
            py_users_flash = python_client.get("/users")
            rs_users_flash = rust_request("GET", "/users", {"cookie": rs_cookie}, None)
            compare_flow("awg-create-agent-error-flash", py_users_flash, rs_users_flash)
            awg_error = "Сервер не создал peer: host-side adapter is unavailable"
            if awg_error not in py_users_flash.text or awg_error not in rs_users_flash.text:
                failures.append("awg-create-agent-error-flash: error flash differs or missing")
                print("FAIL awg-create-agent-error-flash")
            rs_cookie = rust_cookie(rs_users_flash)

            with sqlite3.connect(settings.database_path) as connection:
                connection.execute(
                    "INSERT INTO vpn_user(name,status,public_key,address) VALUES ('diff-awg','active','fake-public-key','10.66.0.99')"
                )
            with sqlite3.connect(args.rust_db) as connection:
                connection.execute(
                    "INSERT INTO vpn_user(name,status,public_key,address) VALUES ('diff-awg','active','fake-public-key','10.66.0.99')"
                )
            py_users_page = python_client.get("/users")
            rs_users_page = rust_request("GET", "/users", {"cookie": rs_cookie}, None)
            users_csrf_py = csrf_from_html(py_users_page.text)
            users_csrf_rs = csrf_from_html(rs_users_page.text)
            rs_cookie = rust_cookie(rs_users_page)
            py_awg_disable = python_client.post(
                "/users/1/disable",
                data={"csrf_token": users_csrf_py},
                follow_redirects=False,
            )
            rs_awg_disable = rust_request(
                "POST",
                "/users/1/disable",
                {
                    "content-type": "application/x-www-form-urlencoded",
                    "cookie": rs_cookie,
                },
                urlencode({"csrf_token": users_csrf_rs}).encode(),
            )
            compare_flow("awg-disable-agent-unavailable", py_awg_disable, rs_awg_disable)
            rs_cookie = rust_cookie(rs_awg_disable)
            py_users_flash = python_client.get("/users")
            rs_users_flash = rust_request("GET", "/users", {"cookie": rs_cookie}, None)
            compare_flow("awg-disable-agent-error-flash", py_users_flash, rs_users_flash)
            if awg_error.replace("Сервер не создал peer", "Сервер не выполнил disable") not in py_users_flash.text or awg_error.replace("Сервер не создал peer", "Сервер не выполнил disable") not in rs_users_flash.text:
                failures.append("awg-disable-agent-error-flash: error flash differs or missing")
                print("FAIL awg-disable-agent-error-flash")
            rs_cookie = rust_cookie(rs_users_flash)
            def vpn_status(database: Path) -> str:
                connection = sqlite3.connect(database)
                try:
                    return connection.execute(
                        "SELECT status FROM vpn_user WHERE name='diff-awg'"
                    ).fetchone()[0]
                finally:
                    connection.close()

            if vpn_status(settings.database_path) != "active" or vpn_status(args.rust_db) != "active":
                failures.append("awg-disable-agent-unavailable: database state changed despite agent error")
                print("FAIL awg-disable-agent-unavailable: unexpected DB mutation")

            # Complete the AWG action matrix. A missing host-agent must prevent
            # enable/delete DB mutations just as it prevents disable mutations.
            for action in ("enable", "delete"):
                py_users_page = python_client.get("/users")
                rs_users_page = rust_request("GET", "/users", {"cookie": rs_cookie}, None)
                csrf_py = csrf_from_html(py_users_page.text)
                csrf_rs = csrf_from_html(rs_users_page.text)
                rs_cookie = rust_cookie(rs_users_page)
                py_action = python_client.post(
                    f"/users/1/{action}",
                    data={"csrf_token": csrf_py},
                    follow_redirects=False,
                )
                rs_action = rust_request(
                    "POST",
                    f"/users/1/{action}",
                    {
                        "content-type": "application/x-www-form-urlencoded",
                        "cookie": rs_cookie,
                    },
                    urlencode({"csrf_token": csrf_rs}).encode(),
                )
                compare_flow(f"awg-{action}-agent-unavailable", py_action, rs_action)
                rs_cookie = rust_cookie(rs_action)
                py_flash = python_client.get("/users")
                rs_flash = rust_request("GET", "/users", {"cookie": rs_cookie}, None)
                compare_flow(f"awg-{action}-agent-error-flash", py_flash, rs_flash)
                if "host-side adapter is unavailable" not in py_flash.text or "host-side adapter is unavailable" not in rs_flash.text:
                    failures.append(f"awg-{action}-agent-error-flash: expected agent error missing")
                    print(f"FAIL awg-{action}-agent-error-flash")
                rs_cookie = rust_cookie(rs_flash)
                if vpn_status(settings.database_path) != "active" or vpn_status(args.rust_db) != "active":
                    failures.append(f"awg-{action}-agent-unavailable: database state changed")
                    print(f"FAIL awg-{action}-agent-unavailable: unexpected DB mutation")

            # Force the SQLite insert to fail after a successful host-side peer
            # creation. Both implementations must compensate by deleting the
            # newly created peer and leave no database row behind.
            trigger_sql = """CREATE TRIGGER fail_rollback_create
                BEFORE INSERT ON vpn_user WHEN NEW.name='rollback-create'
                BEGIN SELECT RAISE(ABORT, 'fixture constraint'); END"""
            for database in (settings.database_path, args.rust_db):
                with sqlite3.connect(database) as connection:
                    connection.execute(trigger_sql)

            python_agent_calls: list[dict] = []
            original_adapter = app_main.adapter

            class RollbackAdapter:
                def __init__(self, inner):
                    self.inner = inner

                def request(self, operation: str, **payload):
                    request = {"operation": operation, **payload}
                    if operation == "create" and payload.get("name") == "rollback-create":
                        python_agent_calls.append(request)
                        return {
                            "name": "rollback-create",
                            "public_key": "rollback-public-key",
                            "address": "10.66.0.250",
                            "config": "[Interface]\\nPrivateKey = fixture\\n",
                        }
                    if operation == "delete" and payload.get("public_key") == "rollback-public-key":
                        python_agent_calls.append(request)
                        return {"ok": True}
                    if operation == "disable" and payload.get("public_key") == "rollback-update-key":
                        python_agent_calls.append(request)
                        return {"ok": True}
                    return self.inner.request(operation, **payload)

                def status(self):
                    return self.inner.status()

            app_main.adapter = lambda configured: RollbackAdapter(original_adapter(configured))
            try:
                py_rollback_page = python_client.get("/users")
                rs_rollback_page = rust_request("GET", "/users", {"cookie": rs_cookie}, None)
                rollback_csrf_py = csrf_from_html(py_rollback_page.text)
                rollback_csrf_rs = csrf_from_html(rs_rollback_page.text)
                rs_cookie = rust_cookie(rs_rollback_page)
                py_rollback = python_client.post(
                    "/users",
                    data={"name": "rollback-create", "expires_at": "", "csrf_token": rollback_csrf_py},
                    follow_redirects=False,
                )
                rs_rollback = rust_request(
                    "POST",
                    "/users",
                    {
                        "content-type": "application/x-www-form-urlencoded",
                        "cookie": rs_cookie,
                    },
                    urlencode({
                        "name": "rollback-create",
                        "expires_at": "",
                        "csrf_token": rollback_csrf_rs,
                    }).encode(),
                )
                compare_flow("awg-create-sqlite-failure-compensation", py_rollback, rs_rollback)
                rs_cookie = rust_cookie(rs_rollback)
                py_rollback_flash = python_client.get("/users")
                rs_rollback_flash = rust_request("GET", "/users", {"cookie": rs_cookie}, None)
                compare_flow("awg-create-sqlite-failure-flash", py_rollback_flash, rs_rollback_flash)
                expected_rollback_flash = "Не удалось сохранить пользователя: fixture constraint"
                if expected_rollback_flash not in py_rollback_flash.text or expected_rollback_flash not in rs_rollback_flash.text:
                    failures.append("awg-create-sqlite-failure-flash: compensation error text differs")
                    print("FAIL awg-create-sqlite-failure-flash")
                rs_cookie = rust_cookie(rs_rollback_flash)
            finally:
                app_main.adapter = original_adapter

            for database in (settings.database_path, args.rust_db):
                with sqlite3.connect(database) as connection:
                    row = connection.execute(
                        "SELECT id FROM vpn_user WHERE name='rollback-create'"
                    ).fetchone()
                    if row is not None:
                        failures.append(f"awg-create-sqlite-failure-compensation: row remains in {database}")
                        print("FAIL awg-create-sqlite-failure-compensation: DB row remains")
            if not any("awg-create-sqlite-failure-compensation: row remains" in failure for failure in failures):
                print("PASS awg-create-sqlite-failure-compensation (no DB row)")

            rollback_user_ids = []
            for database in (settings.database_path, args.rust_db):
                with sqlite3.connect(database) as connection:
                    cursor = connection.execute(
                        "INSERT INTO vpn_user(name,status,public_key,address) VALUES ('rollback-update','active','rollback-update-key','10.66.0.251')"
                    )
                    rollback_user_ids.append(cursor.lastrowid)
                    connection.execute("""CREATE TRIGGER fail_rollback_update
                        BEFORE UPDATE ON vpn_user WHEN OLD.public_key='rollback-update-key'
                        BEGIN SELECT RAISE(ABORT, 'fixture update constraint'); END""")

            py_update_page = python_client.get("/users")
            rs_update_page = rust_request("GET", "/users", {"cookie": rs_cookie}, None)
            update_csrf_py = csrf_from_html(py_update_page.text)
            update_csrf_rs = csrf_from_html(rs_update_page.text)
            rs_cookie = rust_cookie(rs_update_page)
            py_update_status = 500
            py_update_error = None
            app_main.adapter = lambda configured: RollbackAdapter(original_adapter(configured))
            try:
                python_client.post(
                    f"/users/{rollback_user_ids[0]}/disable",
                    data={"csrf_token": update_csrf_py},
                    follow_redirects=False,
                )
            except sqlite3.IntegrityError as error:
                py_update_error = str(error)
            finally:
                app_main.adapter = original_adapter
            rs_update_response = rust_request(
                "POST",
                f"/users/{rollback_user_ids[1]}/disable",
                {
                    "content-type": "application/x-www-form-urlencoded",
                    "cookie": rs_cookie,
                },
                urlencode({"csrf_token": update_csrf_rs}).encode(),
            )
            if py_update_error != "fixture update constraint" or rs_update_response.status_code != py_update_status:
                failures.append(
                    "awg-update-trigger-rollback-http: "
                    f"Python exception={py_update_error!r}, Rust status={rs_update_response.status_code}"
                )
                print("FAIL awg-update-trigger-rollback-http")
            else:
                print("PASS awg-update-trigger-rollback-http (500 on both implementations)")
            rs_cookie = rust_cookie(rs_update_response)
            update_states = []
            for database in (settings.database_path, args.rust_db):
                with sqlite3.connect(database) as connection:
                    update_states.append(connection.execute(
                        "SELECT status FROM vpn_user WHERE public_key='rollback-update-key'"
                    ).fetchone())
            if update_states != [("active",), ("active",)]:
                failures.append(f"awg-update-trigger-rollback-state: {update_states!r}")
                print("FAIL awg-update-trigger-rollback-state")
            else:
                print("PASS awg-update-trigger-rollback-state (both rows remain active)")

            rust_agent_log = args.rust_db.parent.parent / "rust-agent-requests.jsonl"
            rust_agent_calls = []
            if rust_agent_log.exists():
                for line in rust_agent_log.read_text(encoding="utf-8").splitlines():
                    request = json.loads(line)
                    if (
                        (request.get("operation") == "create" and request.get("name") == "rollback-create")
                        or (request.get("operation") == "delete" and request.get("public_key") == "rollback-public-key")
                        or (request.get("operation") == "disable" and request.get("public_key") == "rollback-update-key")
                    ):
                        rust_agent_calls.append(request)
            if python_agent_calls != rust_agent_calls:
                failures.append(
                    "awg-create-compensation-agent-sequence: "
                    f"Python={python_agent_calls!r} Rust={rust_agent_calls!r}"
                )
                print("FAIL awg-create-compensation-agent-sequence")
            else:
                print("PASS awg-create-compensation-agent-sequence (create -> compensating delete -> disable)")

            for label, path in (
                ("awg-unknown-user", "/users/999/enable"),
                ("awg-invalid-action", "/users/1/invalid"),
            ):
                py_response = python_client.post(
                    path,
                    data={"csrf_token": users_csrf_py},
                    follow_redirects=False,
                )
                rs_response = rust_request(
                    "POST",
                    path,
                    {
                        "content-type": "application/x-www-form-urlencoded",
                        "cookie": rs_cookie,
                    },
                    urlencode({"csrf_token": users_csrf_rs}).encode(),
                )
                compare_flow(label, py_response, rs_response)
                rs_cookie = rust_cookie(rs_response)

            # Python treats a row with an empty public_key as a missing user.
            # Rust must not send an empty key to the host-agent in this case.
            empty_key_ids = []
            for database in (settings.database_path, args.rust_db):
                with sqlite3.connect(database) as connection:
                    cursor = connection.execute(
                        "INSERT INTO vpn_user(name,status,public_key,address) VALUES ('empty-public-key','active','','10.66.0.252')"
                    )
                    empty_key_ids.append(cursor.lastrowid)
            py_empty_key_page = python_client.get("/users")
            rs_empty_key_page = rust_request("GET", "/users", {"cookie": rs_cookie}, None)
            empty_key_csrf_py = csrf_from_html(py_empty_key_page.text)
            empty_key_csrf_rs = csrf_from_html(rs_empty_key_page.text)
            rs_cookie = rust_cookie(rs_empty_key_page)
            rust_log_before_empty_key = (
                rust_agent_log.read_text(encoding="utf-8").splitlines()
                if rust_agent_log.exists() else []
            )
            py_empty_key = python_client.post(
                f"/users/{empty_key_ids[0]}/disable",
                data={"csrf_token": empty_key_csrf_py},
                follow_redirects=False,
            )
            rs_empty_key = rust_request(
                "POST",
                f"/users/{empty_key_ids[1]}/disable",
                {
                    "content-type": "application/x-www-form-urlencoded",
                    "cookie": rs_cookie,
                },
                urlencode({"csrf_token": empty_key_csrf_rs}).encode(),
            )
            compare_flow("awg-empty-public-key-is-not-a-user", py_empty_key, rs_empty_key)
            rs_cookie = rust_cookie(rs_empty_key)
            rust_log_after_empty_key = (
                rust_agent_log.read_text(encoding="utf-8").splitlines()
                if rust_agent_log.exists() else []
            )
            if rust_log_after_empty_key != rust_log_before_empty_key:
                failures.append("awg-empty-public-key-is-not-a-user: Rust called host-agent")
                print("FAIL awg-empty-public-key-is-not-a-user: unexpected host-agent request")
            else:
                print("PASS awg-empty-public-key-is-not-a-user (no host-agent request)")

            # Complete the AWG success path with a deterministic agent fixture:
            # create and one-time profile delivery, then disable/enable/delete.
            awg_success_calls_py = []
            success_profile = "[Interface]\nPrivateKey = success-fixture\n"

            class AwgSuccessAdapter:
                def __init__(self, inner):
                    self.inner = inner

                def request(self, operation: str, **payload):
                    request = {"operation": operation, **payload}
                    if operation == "create" and payload.get("name") == "diff-awg-success":
                        awg_success_calls_py.append(request)
                        return {
                            "name": "diff-awg-success",
                            "public_key": "diff-awg-success-key",
                            "address": "10.66.0.253",
                            "config": success_profile,
                        }
                    if operation in {"enable", "disable", "delete"} and payload.get("public_key") == "diff-awg-success-key":
                        awg_success_calls_py.append(request)
                        return {"ok": True}
                    return self.inner.request(operation, **payload)

                def status(self):
                    return self.inner.status()

            py_awg_page = python_client.get("/users")
            rs_awg_page = rust_request("GET", "/users", {"cookie": rs_cookie}, None)
            awg_success_csrf_py = csrf_from_html(py_awg_page.text)
            awg_success_csrf_rs = csrf_from_html(rs_awg_page.text)
            rs_cookie = rust_cookie(rs_awg_page)
            rust_awg_log_before = (
                rust_agent_log.read_text(encoding="utf-8").splitlines()
                if rust_agent_log.exists() else []
            )
            app_main.adapter = lambda configured: AwgSuccessAdapter(original_adapter(configured))
            try:
                py_awg_success = python_client.post(
                    "/users",
                    data={"name": "diff-awg-success", "expires_at": "", "csrf_token": awg_success_csrf_py},
                    follow_redirects=False,
                )
            finally:
                app_main.adapter = original_adapter
            rs_awg_success = rust_request(
                "POST",
                "/users",
                {
                    "content-type": "application/x-www-form-urlencoded",
                    "cookie": rs_cookie,
                },
                urlencode({
                    "name": "diff-awg-success",
                    "expires_at": "",
                    "csrf_token": awg_success_csrf_rs,
                }).encode(),
            )
            compare_flow("awg-create-success", py_awg_success, rs_awg_success)
            rs_cookie = rust_cookie(rs_awg_success)

            py_config_page = python_client.get("/users/config", follow_redirects=False)
            rs_config_page = rust_request("GET", "/users/config", {"cookie": rs_cookie}, None)
            compare_flow("awg-config-page-success", py_config_page, rs_config_page)
            if success_profile not in py_config_page.text or success_profile not in rs_config_page.text:
                failures.append("awg-config-page-success: one-time profile missing from page")
                print("FAIL awg-config-page-success")
            rs_cookie = rust_cookie(rs_config_page)

            py_config_qr = python_client.get("/users/config/qr", follow_redirects=False)
            rs_config_qr = rust_request("GET", "/users/config/qr", {"cookie": rs_cookie}, None)
            compare_flow("awg-config-qr-success", py_config_qr, rs_config_qr)
            if (
                not py_config_qr.content.startswith(b"\x89PNG\r\n\x1a\n")
                or not rs_config_qr.content.startswith(b"\x89PNG\r\n\x1a\n")
                or py_config_qr.headers.get("cache-control") != "no-store"
                or rs_config_qr.headers.get("cache-control") != "no-store"
            ):
                failures.append("awg-config-qr-success: PNG signature or no-store header differs")
                print("FAIL awg-config-qr-success")
            else:
                print("PASS awg-config-qr-success (PNG and no-store)")
            rs_cookie = rust_cookie(rs_config_qr)

            py_config_download = python_client.get("/users/config/download", follow_redirects=False)
            rs_config_download = rust_request("GET", "/users/config/download", {"cookie": rs_cookie}, None)
            compare_flow("awg-config-download-success", py_config_download, rs_config_download)
            if (
                py_config_download.content.decode("utf-8") != success_profile
                or rs_config_download.content.decode("utf-8") != success_profile
                or py_config_download.headers.get("content-disposition") != rs_config_download.headers.get("content-disposition")
            ):
                failures.append("awg-config-download-success: payload or content-disposition differs")
                print("FAIL awg-config-download-success")
            else:
                print("PASS awg-config-download-success (one-time payload and filename)")
            rs_cookie = rust_cookie(rs_config_download)

            success_user_ids = []
            for database in (settings.database_path, args.rust_db):
                with sqlite3.connect(database) as connection:
                    success_user_ids.append(connection.execute(
                        "SELECT id FROM vpn_user WHERE public_key='diff-awg-success-key'"
                    ).fetchone()[0])
            for action, expected_state in (("disable", "disabled"), ("enable", "active"), ("delete", None)):
                py_page = python_client.get("/users")
                rs_page = rust_request("GET", "/users", {"cookie": rs_cookie}, None)
                csrf_py = csrf_from_html(py_page.text)
                csrf_rs = csrf_from_html(rs_page.text)
                rs_cookie = rust_cookie(rs_page)
                app_main.adapter = lambda configured: AwgSuccessAdapter(original_adapter(configured))
                try:
                    py_action = python_client.post(
                        f"/users/{success_user_ids[0]}/{action}",
                        data={"csrf_token": csrf_py},
                        follow_redirects=False,
                    )
                finally:
                    app_main.adapter = original_adapter
                rs_action = rust_request(
                    "POST",
                    f"/users/{success_user_ids[1]}/{action}",
                    {
                        "content-type": "application/x-www-form-urlencoded",
                        "cookie": rs_cookie,
                    },
                    urlencode({"csrf_token": csrf_rs}).encode(),
                )
                compare_flow(f"awg-{action}-success", py_action, rs_action)
                rs_cookie = rust_cookie(rs_action)
                states = []
                for database in (settings.database_path, args.rust_db):
                    with sqlite3.connect(database) as connection:
                        states.append(connection.execute(
                            "SELECT status FROM vpn_user WHERE public_key='diff-awg-success-key'"
                        ).fetchone())
                expected_row = (expected_state,) if expected_state is not None else None
                if states != [expected_row, expected_row]:
                    failures.append(f"awg-{action}-success-sqlite-state: {states!r}")
                    print(f"FAIL awg-{action}-success-sqlite-state")

            rust_awg_log_after = (
                rust_agent_log.read_text(encoding="utf-8").splitlines()
                if rust_agent_log.exists() else []
            )
            rust_awg_success_calls = []
            for line in rust_awg_log_after[len(rust_awg_log_before):]:
                request = json.loads(line)
                if (
                    (request.get("operation") == "create" and request.get("name") == "diff-awg-success")
                    or request.get("public_key") == "diff-awg-success-key"
                ):
                    rust_awg_success_calls.append(request)
            if awg_success_calls_py != rust_awg_success_calls:
                failures.append(
                    "awg-success-agent-sequence: "
                    f"Python={awg_success_calls_py!r} Rust={rust_awg_success_calls!r}"
                )
                print("FAIL awg-success-agent-sequence")
            else:
                print("PASS awg-success-agent-sequence (create, disable, enable, delete)")

            # Stateful Hysteria2 action: the Python route commits the status
            # change before asking the host-agent to kick existing sessions.
            py_hy2_page = python_client.get("/hysteria")
            rs_hy2_page = rust_request("GET", "/hysteria", {"cookie": rs_cookie}, None)
            hy2_csrf_py = csrf_from_html(py_hy2_page.text)
            hy2_csrf_rs = csrf_from_html(rs_hy2_page.text)
            rs_cookie = rust_cookie(rs_hy2_page)
            for label, path in (
                ("hysteria-unknown-user", "/hysteria/999/disable"),
                ("hysteria-invalid-action", "/hysteria/1/restart"),
            ):
                py_response = python_client.post(
                    path,
                    data={"csrf_token": hy2_csrf_py},
                    follow_redirects=False,
                )
                rs_response = rust_request(
                    "POST",
                    path,
                    {
                        "content-type": "application/x-www-form-urlencoded",
                        "cookie": rs_cookie,
                    },
                    urlencode({"csrf_token": hy2_csrf_rs}).encode(),
                )
                compare_flow(label, py_response, rs_response)
                rs_cookie = rust_cookie(rs_response)
            py_hy2_disable = python_client.post(
                "/hysteria/1/disable",
                data={"csrf_token": hy2_csrf_py},
                follow_redirects=False,
            )
            rs_hy2_disable = rust_request(
                "POST",
                "/hysteria/1/disable",
                {
                    "content-type": "application/x-www-form-urlencoded",
                    "cookie": rs_cookie,
                },
                urlencode({"csrf_token": hy2_csrf_rs}).encode(),
            )
            compare_flow("hysteria-disable-agent-unavailable", py_hy2_disable, rs_hy2_disable)
            rs_cookie = rust_cookie(rs_hy2_disable)
            py_hy2_flash = python_client.get("/hysteria")
            rs_hy2_flash = rust_request("GET", "/hysteria", {"cookie": rs_cookie}, None)
            compare_flow("hysteria-disable-agent-error-flash", py_hy2_flash, rs_hy2_flash)
            hy2_kick_error = (
                "Доступ обновлён, но активную сессию diff-hy2 не удалось завершить: "
                "host-side adapter is unavailable"
            )
            if hy2_kick_error not in py_hy2_flash.text or hy2_kick_error not in rs_hy2_flash.text:
                failures.append("hysteria-disable-agent-error-flash: error flash differs or missing")
                print("FAIL hysteria-disable-agent-error-flash")
            rs_cookie = rust_cookie(rs_hy2_flash)
            py_hy2_status = sqlite3.connect(settings.database_path).execute(
                "SELECT status FROM hysteria_user WHERE name='diff-hy2'"
            ).fetchone()[0]
            rs_hy2_status = sqlite3.connect(args.rust_db).execute(
                "SELECT status FROM hysteria_user WHERE name='diff-hy2'"
            ).fetchone()[0]
            if py_hy2_status != "disabled" or rs_hy2_status != "disabled":
                failures.append(
                    f"hysteria-disable-agent-unavailable: expected disabled state, Python={py_hy2_status!r}, Rust={rs_hy2_status!r}"
                )
                print("FAIL hysteria-disable-agent-unavailable: unexpected DB state")

            # Exercise the remaining Hysteria2 action branches. Enable is a
            # database-only action; rotate and delete commit locally before the
            # best-effort session kick, so an unavailable agent must not undo
            # those mutations.
            for action in ("enable", "rotate", "delete"):
                py_page = python_client.get("/hysteria")
                rs_page = rust_request("GET", "/hysteria", {"cookie": rs_cookie}, None)
                csrf_py = csrf_from_html(py_page.text)
                csrf_rs = csrf_from_html(rs_page.text)
                rs_cookie = rust_cookie(rs_page)
                py_action = python_client.post(
                    f"/hysteria/1/{action}",
                    data={"csrf_token": csrf_py},
                    follow_redirects=False,
                )
                rs_action = rust_request(
                    "POST",
                    f"/hysteria/1/{action}",
                    {
                        "content-type": "application/x-www-form-urlencoded",
                        "cookie": rs_cookie,
                    },
                    urlencode({"csrf_token": csrf_rs}).encode(),
                )
                compare_flow(f"hysteria-{action}-action", py_action, rs_action)
                rs_cookie = rust_cookie(rs_action)
                py_flash = python_client.get("/hysteria")
                rs_flash = rust_request("GET", "/hysteria", {"cookie": rs_cookie}, None)
                compare_flow(f"hysteria-{action}-flash", py_flash, rs_flash)
                if action == "enable":
                    # The page itself reports host status independently of the
                    # action flash; audit parity below verifies enable did not
                    # emit a HY2_KICK event.
                    pass
                elif "host-side adapter is unavailable" not in py_flash.text or "host-side adapter is unavailable" not in rs_flash.text:
                    failures.append(f"hysteria-{action}-flash: expected kick error missing")
                    print(f"FAIL hysteria-{action}-flash")
                rs_cookie = rust_cookie(rs_flash)
                connection_py = sqlite3.connect(settings.database_path)
                connection_rs = sqlite3.connect(args.rust_db)
                try:
                    state_py = connection_py.execute(
                        "SELECT status FROM hysteria_user WHERE name='diff-hy2'"
                    ).fetchone()
                    state_rs = connection_rs.execute(
                        "SELECT status FROM hysteria_user WHERE name='diff-hy2'"
                    ).fetchone()
                finally:
                    connection_py.close()
                    connection_rs.close()
                expected_state = ("active",) if action in {"enable", "rotate"} else None
                if state_py != expected_state or state_rs != expected_state:
                    failures.append(
                        f"hysteria-{action}-sqlite-state: expected {expected_state!r}, Python={state_py!r}, Rust={state_rs!r}"
                    )
                    print(f"FAIL hysteria-{action}-sqlite-state")
                    print(f"  expected={expected_state!r} Python={state_py!r} Rust={state_rs!r}")

            # A trigger failure must abort the database mutation before any
            # session kick or audit event is emitted, on both implementations.
            hy2_rollback_ids = []
            for database in (settings.database_path, args.rust_db):
                with sqlite3.connect(database) as connection:
                    cursor = connection.execute(
                        "INSERT INTO hysteria_user(name,password,status) VALUES ('diff-hy2-rollback','rollback-secret','active')"
                    )
                    hy2_rollback_ids.append(cursor.lastrowid)
                    connection.execute("""CREATE TRIGGER fail_hy2_action_update
                        BEFORE UPDATE ON hysteria_user WHEN OLD.name='diff-hy2-rollback'
                        BEGIN SELECT RAISE(ABORT, 'fixture hy2 update constraint'); END""")
            py_rollback_page = python_client.get("/hysteria")
            rs_rollback_page = rust_request("GET", "/hysteria", {"cookie": rs_cookie}, None)
            rollback_csrf_py = csrf_from_html(py_rollback_page.text)
            rollback_csrf_rs = csrf_from_html(rs_rollback_page.text)
            rs_cookie = rust_cookie(rs_rollback_page)
            rust_log_before_hy2_rollback = (
                rust_agent_log.read_text(encoding="utf-8").splitlines()
                if rust_agent_log.exists() else []
            )
            python_audit_path = root / "python-audit.log"
            rust_audit_path = args.rust_db.parent / "audit.log"
            python_audit_before = python_audit_path.read_text(encoding="utf-8") if python_audit_path.exists() else ""
            rust_audit_before = rust_audit_path.read_text(encoding="utf-8") if rust_audit_path.exists() else ""
            py_hy2_rollback_error = None
            try:
                python_client.post(
                    f"/hysteria/{hy2_rollback_ids[0]}/disable",
                    data={"csrf_token": rollback_csrf_py},
                    follow_redirects=False,
                )
            except sqlite3.IntegrityError as error:
                py_hy2_rollback_error = str(error)
            rs_hy2_rollback = rust_request(
                "POST",
                f"/hysteria/{hy2_rollback_ids[1]}/disable",
                {
                    "content-type": "application/x-www-form-urlencoded",
                    "cookie": rs_cookie,
                },
                urlencode({"csrf_token": rollback_csrf_rs}).encode(),
            )
            if py_hy2_rollback_error != "fixture hy2 update constraint" or rs_hy2_rollback.status_code != 500:
                failures.append(
                    "hysteria-update-trigger-rollback-http: "
                    f"Python exception={py_hy2_rollback_error!r}, Rust status={rs_hy2_rollback.status_code}"
                )
                print("FAIL hysteria-update-trigger-rollback-http")
            else:
                print("PASS hysteria-update-trigger-rollback-http (500-equivalent on both implementations)")
            rs_cookie = rust_cookie(rs_hy2_rollback)
            rollback_states = []
            for database in (settings.database_path, args.rust_db):
                with sqlite3.connect(database) as connection:
                    rollback_states.append(connection.execute(
                        "SELECT status FROM hysteria_user WHERE name='diff-hy2-rollback'"
                    ).fetchone())
            if rollback_states != [("active",), ("active",)]:
                failures.append(f"hysteria-update-trigger-rollback-state: {rollback_states!r}")
                print("FAIL hysteria-update-trigger-rollback-state")
            elif (
                (python_audit_path.read_text(encoding="utf-8") if python_audit_path.exists() else "") != python_audit_before
                or (rust_audit_path.read_text(encoding="utf-8") if rust_audit_path.exists() else "") != rust_audit_before
            ):
                failures.append("hysteria-update-trigger-rollback-audit: audit changed after failed mutation")
                print("FAIL hysteria-update-trigger-rollback-audit")
            elif (
                (rust_agent_log.read_text(encoding="utf-8").splitlines() if rust_agent_log.exists() else [])
                != rust_log_before_hy2_rollback
            ):
                failures.append("hysteria-update-trigger-rollback-agent: Rust called agent after DB failure")
                print("FAIL hysteria-update-trigger-rollback-agent")
            else:
                print("PASS hysteria-update-trigger-rollback-state (no mutation, audit or agent side effect)")

            # Exercise successful Hysteria2 session-kick responses. These paths
            # must persist the action first, then record HY2_KICK_OK and
            # HY2_USER_ACTION in the same order as the Python reference.
            hy2_success_ids = []
            for database in (settings.database_path, args.rust_db):
                with sqlite3.connect(database) as connection:
                    cursor = connection.execute(
                        "INSERT INTO hysteria_user(name,password,status) VALUES ('diff-hy2-success','hy2-success-secret','active')"
                    )
                    hy2_success_ids.append(cursor.lastrowid)
            hy2_success_calls_py = []

            class Hy2SuccessAdapter:
                def __init__(self, inner):
                    self.inner = inner

                def request(self, operation: str, **payload):
                    if operation == "hy2_kick" and payload.get("names") == ["diff-hy2-success"]:
                        hy2_success_calls_py.append({"operation": operation, **payload})
                        return {"ok": True}
                    return self.inner.request(operation, **payload)

                def status(self):
                    return self.inner.status()

            rust_hy2_log_before = (
                rust_agent_log.read_text(encoding="utf-8").splitlines()
                if rust_agent_log.exists() else []
            )
            for action, expected_state in (("disable", "disabled"), ("rotate", "active"), ("delete", None)):
                py_page = python_client.get("/hysteria")
                rs_page = rust_request("GET", "/hysteria", {"cookie": rs_cookie}, None)
                csrf_py = csrf_from_html(py_page.text)
                csrf_rs = csrf_from_html(rs_page.text)
                rs_cookie = rust_cookie(rs_page)
                app_main.adapter = lambda configured: Hy2SuccessAdapter(original_adapter(configured))
                try:
                    py_action = python_client.post(
                        f"/hysteria/{hy2_success_ids[0]}/{action}",
                        data={"csrf_token": csrf_py},
                        follow_redirects=False,
                    )
                finally:
                    app_main.adapter = original_adapter
                rs_action = rust_request(
                    "POST",
                    f"/hysteria/{hy2_success_ids[1]}/{action}",
                    {
                        "content-type": "application/x-www-form-urlencoded",
                        "cookie": rs_cookie,
                    },
                    urlencode({"csrf_token": csrf_rs}).encode(),
                )
                compare_flow(f"hysteria-{action}-success", py_action, rs_action)
                rs_cookie = rust_cookie(rs_action)
                py_flash = python_client.get("/hysteria")
                rs_flash = rust_request("GET", "/hysteria", {"cookie": rs_cookie}, None)
                compare_flow(f"hysteria-{action}-success-flash", py_flash, rs_flash)
                success_message = (
                    f"Операция {action} выполнена; активные подключения diff-hy2-success завершены."
                )
                if success_message not in py_flash.text or success_message not in rs_flash.text:
                    failures.append(f"hysteria-{action}-success-flash: success message missing")
                    print(f"FAIL hysteria-{action}-success-flash")
                rs_cookie = rust_cookie(rs_flash)
                states = []
                for database in (settings.database_path, args.rust_db):
                    with sqlite3.connect(database) as connection:
                        states.append(connection.execute(
                            "SELECT status FROM hysteria_user WHERE name='diff-hy2-success'"
                        ).fetchone())
                expected_row = (expected_state,) if expected_state is not None else None
                if states != [expected_row, expected_row]:
                    failures.append(f"hysteria-{action}-success-sqlite-state: {states!r}")
                    print(f"FAIL hysteria-{action}-success-sqlite-state")

            rust_hy2_log_after = (
                rust_agent_log.read_text(encoding="utf-8").splitlines()
                if rust_agent_log.exists() else []
            )
            rust_hy2_success_calls = [
                json.loads(line)
                for line in rust_hy2_log_after[len(rust_hy2_log_before):]
                if json.loads(line).get("operation") == "hy2_kick"
                and json.loads(line).get("names") == ["diff-hy2-success"]
            ]
            if hy2_success_calls_py != rust_hy2_success_calls:
                failures.append(
                    "hysteria-success-agent-sequence: "
                    f"Python={hy2_success_calls_py!r} Rust={rust_hy2_success_calls!r}"
                )
                print("FAIL hysteria-success-agent-sequence")
            else:
                print("PASS hysteria-success-agent-sequence (three successful session kicks)")

            # MTProto and Fail2ban valid-form paths exercise authenticated
            # handlers beyond the missing-field validation cases above.
            py_mt_page = python_client.get("/mtproto")
            rs_mt_page = rust_request("GET", "/mtproto", {"cookie": rs_cookie}, None)
            mt_csrf_py = csrf_from_html(py_mt_page.text)
            mt_csrf_rs = csrf_from_html(rs_mt_page.text)
            rs_cookie = rust_cookie(rs_mt_page)
            py_mt_create = python_client.post(
                "/mtproto",
                data={"name": "diff-mt-new", "csrf_token": mt_csrf_py},
                follow_redirects=False,
            )
            rs_mt_create = rust_request(
                "POST",
                "/mtproto",
                {
                    "content-type": "application/x-www-form-urlencoded",
                    "cookie": rs_cookie,
                },
                urlencode({"name": "diff-mt-new", "csrf_token": mt_csrf_rs}).encode(),
            )
            compare_flow("mtproto-create-agent-unavailable", py_mt_create, rs_mt_create)
            rs_cookie = rust_cookie(rs_mt_create)
            py_mt_flash = python_client.get("/mtproto")
            rs_mt_flash = rust_request("GET", "/mtproto", {"cookie": rs_cookie}, None)
            compare_flow("mtproto-create-agent-error-flash", py_mt_flash, rs_mt_flash)
            mt_create_error = "Движок не выполнил создание клиента diff-mt-new: host-side adapter is unavailable"
            if mt_create_error not in py_mt_flash.text or mt_create_error not in rs_mt_flash.text:
                failures.append("mtproto-create-agent-error-flash: error flash differs or missing")
                print("FAIL mtproto-create-agent-error-flash")
            rs_cookie = rust_cookie(rs_mt_flash)

            def mtproto_post(label: str, path: str, form_py, form_rs) -> None:
                nonlocal rs_cookie
                py_response = python_client.post(path, data=form_py, follow_redirects=False)
                rs_response = rust_request(
                    "POST",
                    path,
                    {
                        "content-type": "application/x-www-form-urlencoded",
                        "cookie": rs_cookie,
                    },
                    urlencode(form_rs, doseq=True).encode(),
                )
                compare_flow(label, py_response, rs_response)
                rs_cookie = rust_cookie(rs_response)
                py_page = python_client.get("/mtproto")
                rs_page = rust_request("GET", "/mtproto", {"cookie": rs_cookie}, None)
                compare_flow(f"{label}-flash", py_page, rs_page)
                if "host-side adapter is unavailable" not in py_page.text or "host-side adapter is unavailable" not in rs_page.text:
                    failures.append(f"{label}-flash: expected agent error missing")
                    print(f"FAIL {label}-flash")
                rs_cookie = rust_cookie(rs_page)

            for action in ("enable", "disable", "rotate", "delete"):
                mtproto_post(
                    f"mtproto-{action}-agent-unavailable",
                    f"/mtproto/diff-mt-new/{action}",
                    {"csrf_token": mt_csrf_py},
                    {"csrf_token": mt_csrf_rs},
                )

            mtproto_post(
                "mtproto-domain-agent-unavailable",
                "/mtproto/domain",
                {"domain": "next.example.org", "keep_previous": "on", "csrf_token": mt_csrf_py},
                {"domain": "next.example.org", "keep_previous": "on", "csrf_token": mt_csrf_rs},
            )
            mtproto_post(
                "mtproto-pool-agent-unavailable",
                "/mtproto/pool",
                {"domains": ["Old.Example.org", "Older.Example.org"], "csrf_token": mt_csrf_py},
                {"domains": ["Old.Example.org", "Older.Example.org"], "csrf_token": mt_csrf_rs},
            )

            # Successful MTProto responses are supplied by the same isolated
            # host-agent contract on both sides. This exercises panel-side
            # success handling and compares the exact operation payloads.
            mt_success_calls_py = []

            def mt_success_result(operation, payload):
                if operation == "mtproto_create" and payload.get("name") == "diff-mt-ok":
                    return {
                        "user": {"name": "diff-mt-ok", "enabled": True, "in_runtime": True},
                        "secret": "one-time-mt-secret",
                        "revision": "mt-rev-create",
                    }
                if operation == "mtproto_action" and payload.get("name") == "diff-mt-ok":
                    action = payload.get("action")
                    return {
                        "action": action,
                        "name": "diff-mt-ok",
                        "user": {"name": "diff-mt-ok", "enabled": action != "disable"},
                        "revision": f"mt-rev-{action}",
                    }
                if operation == "mtproto_domain" and payload.get("domain") == "new.example.org":
                    return {
                        "domain": "new.example.org",
                        "pool": ["old.example.org"],
                        "reload": {"state": "succeeded", "reload_id": "reload-fixture"},
                    }
                if operation == "mtproto_pool" and payload.get("domains") == ["older.example.org", "oldest.example.org"]:
                    return {
                        "domain": "new.example.org",
                        "pool": ["older.example.org", "oldest.example.org"],
                        "reload": {"state": "succeeded", "reload_id": "reload-fixture-2"},
                    }
                return None

            class MtprotoSuccessAdapter:
                def __init__(self, inner):
                    self.inner = inner

                def request(self, operation: str, **payload):
                    result = mt_success_result(operation, payload)
                    if result is not None:
                        mt_success_calls_py.append({"operation": operation, **payload})
                        return result
                    return self.inner.request(operation, **payload)

                def status(self):
                    return self.inner.status()

            def mtproto_success_post(label: str, path: str, form_py, form_rs, expected_flash: str) -> None:
                nonlocal rs_cookie
                app_main.adapter = lambda configured: MtprotoSuccessAdapter(original_adapter(configured))
                try:
                    py_response = python_client.post(path, data=form_py, follow_redirects=False)
                finally:
                    app_main.adapter = original_adapter
                rs_response = rust_request(
                    "POST",
                    path,
                    {
                        "content-type": "application/x-www-form-urlencoded",
                        "cookie": rs_cookie,
                    },
                    urlencode(form_rs, doseq=True).encode(),
                )
                compare_flow(label, py_response, rs_response)
                rs_cookie = rust_cookie(rs_response)
                py_page = python_client.get("/mtproto")
                rs_page = rust_request("GET", "/mtproto", {"cookie": rs_cookie}, None)
                compare_flow(f"{label}-flash", py_page, rs_page)
                if expected_flash not in py_page.text or expected_flash not in rs_page.text:
                    failures.append(f"{label}-flash: expected success message missing")
                    print(f"FAIL {label}-flash")
                rs_cookie = rust_cookie(rs_page)

            mtproto_success_post(
                "mtproto-create-success",
                "/mtproto",
                {"name": "diff-mt-ok", "csrf_token": mt_csrf_py},
                {"name": "diff-mt-ok", "csrf_token": mt_csrf_rs},
                "Клиент diff-mt-ok создан и добавлен в конфиг движка.",
            )
            for action, expected_flash in (
                ("enable", "diff-mt-ok снова принимается узлом."),
                ("disable", "diff-mt-ok выключен: новые соединения отвергаются, живые сессии движок оборвал."),
                ("rotate", "Секрет diff-mt-ok заменён — прежняя ссылка больше не работает, выдайте новую."),
                ("delete", "diff-mt-ok удалён из конфига движка вместе с его адресами в квотах."),
            ):
                mtproto_success_post(
                    f"mtproto-{action}-success",
                    f"/mtproto/diff-mt-ok/{action}",
                    {"csrf_token": mt_csrf_py},
                    {"csrf_token": mt_csrf_rs},
                    expected_flash,
                )
            mtproto_success_post(
                "mtproto-domain-success",
                "/mtproto/domain",
                {"domain": "new.example.org", "keep_previous": "on", "csrf_token": mt_csrf_py},
                {"domain": "new.example.org", "keep_previous": "on", "csrf_token": mt_csrf_rs},
                "Домен new.example.org записан в конфиг движка, перегрузка генерации завершена. В пуле остались прежние: old.example.org — ссылки на них продолжают работать.",
            )
            mtproto_success_post(
                "mtproto-pool-success",
                "/mtproto/pool",
                {"domains": ["Older.Example.org", "Oldest.Example.org"], "csrf_token": mt_csrf_py},
                {"domains": ["Older.Example.org", "Oldest.Example.org"], "csrf_token": mt_csrf_rs},
                "В пуле: older.example.org, oldest.example.org",
            )

            rust_mt_success_calls = []
            if rust_agent_log.exists():
                for line in rust_agent_log.read_text(encoding="utf-8").splitlines():
                    request = json.loads(line)
                    if (
                        (request.get("operation") == "mtproto_create" and request.get("name") == "diff-mt-ok")
                        or (request.get("operation") == "mtproto_action" and request.get("name") == "diff-mt-ok")
                        or (request.get("operation") == "mtproto_domain" and request.get("domain") == "new.example.org")
                        or (request.get("operation") == "mtproto_pool" and request.get("domains") == ["older.example.org", "oldest.example.org"])
                    ):
                        rust_mt_success_calls.append(request)
            if mt_success_calls_py != rust_mt_success_calls:
                failures.append(
                    "mtproto-success-agent-payloads: "
                    f"Python={mt_success_calls_py!r} Rust={rust_mt_success_calls!r}"
                )
                print("FAIL mtproto-success-agent-payloads")
            else:
                print("PASS mtproto-success-agent-payloads (create, four actions, domain, pool)")

            py_invalid_mt = python_client.post(
                "/mtproto/diff-mt-new/invalid",
                data={"csrf_token": mt_csrf_py},
                follow_redirects=False,
            )
            rs_invalid_mt = rust_request(
                "POST",
                "/mtproto/diff-mt-new/invalid",
                {
                    "content-type": "application/x-www-form-urlencoded",
                    "cookie": rs_cookie,
                },
                urlencode({"csrf_token": mt_csrf_rs}).encode(),
            )
            compare_flow("mtproto-invalid-action", py_invalid_mt, rs_invalid_mt)
            rs_cookie = rust_cookie(rs_invalid_mt)

            py_services = python_client.get("/services")
            rs_services = rust_request("GET", "/services", {"cookie": rs_cookie}, None)
            services_csrf_py = csrf_from_html(py_services.text)
            services_csrf_rs = csrf_from_html(rs_services.text)
            rs_cookie = rust_cookie(rs_services)
            f2b_form_py = {
                "action": "ban", "jail": "sshd", "ip": "203.0.113.9",
                "csrf_token": services_csrf_py,
            }
            f2b_form_rs = {**f2b_form_py, "csrf_token": services_csrf_rs}
            py_f2b = python_client.post("/fail2ban", data=f2b_form_py, follow_redirects=False)
            rs_f2b = rust_request(
                "POST",
                "/fail2ban",
                {
                    "content-type": "application/x-www-form-urlencoded",
                    "cookie": rs_cookie,
                },
                urlencode(f2b_form_rs).encode(),
            )
            compare_flow("fail2ban-ban-agent-unavailable", py_f2b, rs_f2b)
            rs_cookie = rust_cookie(rs_f2b)
            py_services_flash = python_client.get("/services")
            rs_services_flash = rust_request("GET", "/services", {"cookie": rs_cookie}, None)
            compare_flow("fail2ban-agent-error-flash", py_services_flash, rs_services_flash)
            f2b_error = "Fail2ban не выполнил команду по 203.0.113.9: host-side adapter is unavailable"
            if f2b_error not in py_services_flash.text or f2b_error not in rs_services_flash.text:
                failures.append("fail2ban-agent-error-flash: error flash differs or missing")
                print("FAIL fail2ban-agent-error-flash")
            rs_cookie = rust_cookie(rs_services_flash)

            # Exercise the successful Fail2ban response and its operator-facing
            # flash message, not only the unavailable-agent error branch.
            success_ip = "203.0.113.10"
            python_f2b_success_calls = []
            class Fail2banSuccessAdapter:
                def __init__(self, inner):
                    self.inner = inner

                def request(self, operation: str, **payload):
                    if operation == "f2b" and payload.get("ip") == success_ip:
                        python_f2b_success_calls.append({"operation": operation, **payload})
                        return {"banned": 7}
                    return self.inner.request(operation, **payload)

                def status(self):
                    return self.inner.status()

            success_form_py = {
                "action": "ban", "jail": "sshd", "ip": success_ip,
                "csrf_token": csrf_from_html(py_services_flash.text),
            }
            success_form_rs = {
                **success_form_py,
                "csrf_token": csrf_from_html(rs_services_flash.text),
            }
            app_main.adapter = lambda configured: Fail2banSuccessAdapter(original_adapter(configured))
            try:
                py_f2b_success = python_client.post(
                    "/fail2ban", data=success_form_py, follow_redirects=False
                )
            finally:
                app_main.adapter = original_adapter
            rs_f2b_success = rust_request(
                "POST",
                "/fail2ban",
                {
                    "content-type": "application/x-www-form-urlencoded",
                    "cookie": rs_cookie,
                },
                urlencode(success_form_rs).encode(),
            )
            compare_flow("fail2ban-ban-success", py_f2b_success, rs_f2b_success)
            rs_cookie = rust_cookie(rs_f2b_success)
            py_f2b_success_flash = python_client.get("/services", follow_redirects=False)
            rs_f2b_success_flash = rust_request(
                "GET", "/services", {"cookie": rs_cookie}, None
            )
            compare_flow("fail2ban-ban-success-flash", py_f2b_success_flash, rs_f2b_success_flash)
            expected_f2b_success = f"{success_ip} забанен в jail sshd, всего в бане 7."
            if expected_f2b_success not in py_f2b_success_flash.text or expected_f2b_success not in rs_f2b_success_flash.text:
                failures.append("fail2ban-ban-success-flash: success message differs or missing")
                print("FAIL fail2ban-ban-success-flash")
            rs_cookie = rust_cookie(rs_f2b_success_flash)
            rust_f2b_success_calls = []
            if rust_agent_log.exists():
                for line in rust_agent_log.read_text(encoding="utf-8").splitlines():
                    request = json.loads(line)
                    if request.get("operation") == "f2b" and request.get("ip") == success_ip:
                        rust_f2b_success_calls.append(request)
            if python_f2b_success_calls != rust_f2b_success_calls:
                failures.append(
                    "fail2ban-ban-success-agent-payload: "
                    f"Python={python_f2b_success_calls!r} Rust={rust_f2b_success_calls!r}"
                )
                print("FAIL fail2ban-ban-success-agent-payload")
            else:
                print("PASS fail2ban-ban-success-agent-payload")

            # Cover both unban outcomes as well; the earlier matrix exercised
            # only the ban operation, although the route has a separate flash
            # branch and audit event for unban.
            unban_error_ip = "203.0.113.12"
            unban_error_form_py = {
                "action": "unban", "jail": "sshd", "ip": unban_error_ip,
                "csrf_token": csrf_from_html(py_f2b_success_flash.text),
            }
            unban_error_form_rs = {
                **unban_error_form_py,
                "csrf_token": csrf_from_html(rs_f2b_success_flash.text),
            }
            py_unban_error = python_client.post(
                "/fail2ban", data=unban_error_form_py, follow_redirects=False
            )
            rs_unban_error = rust_request(
                "POST",
                "/fail2ban",
                {
                    "content-type": "application/x-www-form-urlencoded",
                    "cookie": rs_cookie,
                },
                urlencode(unban_error_form_rs).encode(),
            )
            compare_flow("fail2ban-unban-agent-unavailable", py_unban_error, rs_unban_error)
            rs_cookie = rust_cookie(rs_unban_error)
            py_unban_error_flash = python_client.get("/services")
            rs_unban_error_flash = rust_request("GET", "/services", {"cookie": rs_cookie}, None)
            compare_flow("fail2ban-unban-agent-error-flash", py_unban_error_flash, rs_unban_error_flash)
            expected_unban_error = f"Fail2ban не выполнил команду по {unban_error_ip}: host-side adapter is unavailable"
            if expected_unban_error not in py_unban_error_flash.text or expected_unban_error not in rs_unban_error_flash.text:
                failures.append("fail2ban-unban-agent-error-flash: error message missing")
                print("FAIL fail2ban-unban-agent-error-flash")
            rs_cookie = rust_cookie(rs_unban_error_flash)

            unban_success_ip = "203.0.113.11"
            python_unban_calls = []

            class Fail2banUnbanSuccessAdapter:
                def __init__(self, inner):
                    self.inner = inner

                def request(self, operation: str, **payload):
                    if operation == "f2b" and payload.get("action") == "unban" and payload.get("ip") == unban_success_ip:
                        python_unban_calls.append({"operation": operation, **payload})
                        return {"ok": True}
                    return self.inner.request(operation, **payload)

                def status(self):
                    return self.inner.status()

            unban_success_form_py = {
                "action": "unban", "jail": "sshd", "ip": unban_success_ip,
                "csrf_token": csrf_from_html(py_unban_error_flash.text),
            }
            unban_success_form_rs = {
                **unban_success_form_py,
                "csrf_token": csrf_from_html(rs_unban_error_flash.text),
            }
            rust_f2b_log_before_unban = (
                rust_agent_log.read_text(encoding="utf-8").splitlines()
                if rust_agent_log.exists() else []
            )
            app_main.adapter = lambda configured: Fail2banUnbanSuccessAdapter(original_adapter(configured))
            try:
                py_unban_success = python_client.post(
                    "/fail2ban", data=unban_success_form_py, follow_redirects=False
                )
            finally:
                app_main.adapter = original_adapter
            rs_unban_success = rust_request(
                "POST",
                "/fail2ban",
                {
                    "content-type": "application/x-www-form-urlencoded",
                    "cookie": rs_cookie,
                },
                urlencode(unban_success_form_rs).encode(),
            )
            compare_flow("fail2ban-unban-success", py_unban_success, rs_unban_success)
            rs_cookie = rust_cookie(rs_unban_success)
            py_unban_success_flash = python_client.get("/services")
            rs_unban_success_flash = rust_request("GET", "/services", {"cookie": rs_cookie}, None)
            compare_flow("fail2ban-unban-success-flash", py_unban_success_flash, rs_unban_success_flash)
            expected_unban_success = f"Бан по {unban_success_ip} снят в jail sshd; неудачные попытки этого адреса обнулены."
            if expected_unban_success not in py_unban_success_flash.text or expected_unban_success not in rs_unban_success_flash.text:
                failures.append("fail2ban-unban-success-flash: success message missing")
                print("FAIL fail2ban-unban-success-flash")
            rs_cookie = rust_cookie(rs_unban_success_flash)
            rust_unban_calls = []
            rust_f2b_log_after_unban = (
                rust_agent_log.read_text(encoding="utf-8").splitlines()
                if rust_agent_log.exists() else []
            )
            for line in rust_f2b_log_after_unban[len(rust_f2b_log_before_unban):]:
                request = json.loads(line)
                if request.get("operation") == "f2b" and request.get("action") == "unban" and request.get("ip") == unban_success_ip:
                    rust_unban_calls.append(request)
            if python_unban_calls != rust_unban_calls:
                failures.append(
                    "fail2ban-unban-success-agent-payload: "
                    f"Python={python_unban_calls!r} Rust={rust_unban_calls!r}"
                )
                print("FAIL fail2ban-unban-success-agent-payload")
            else:
                print("PASS fail2ban-unban-success-agent-payload")

            # Password routes share the same mutation helper but intentionally
            # redirect to different pages on validation failure. Exercise both
            # failure paths, same-password rejection, success/session clearing,
            # and a fresh login with the replacement credential.
            py_settings_page = python_client.get("/settings")
            rs_settings_page = rust_request("GET", "/settings", {"cookie": rs_cookie}, None)
            settings_csrf_py = csrf_from_html(py_settings_page.text)
            settings_csrf_rs = csrf_from_html(rs_settings_page.text)
            rs_cookie = rust_cookie(rs_settings_page)

            py_bad_current = python_client.post(
                "/settings",
                data={
                    "current_password": "wrong-current-password",
                    "new_password": "replacement-password-123",
                    "csrf_token": settings_csrf_py,
                },
                follow_redirects=False,
            )
            rs_bad_current = rust_request(
                "POST",
                "/settings",
                {"content-type": "application/x-www-form-urlencoded", "cookie": rs_cookie},
                urlencode({
                    "current_password": "wrong-current-password",
                    "new_password": "replacement-password-123",
                    "csrf_token": settings_csrf_rs,
                }).encode(),
            )
            compare_flow("settings-password-wrong-current", py_bad_current, rs_bad_current)
            rs_cookie = rust_cookie(rs_bad_current)
            py_settings_flash = python_client.get("/settings")
            rs_settings_flash = rust_request("GET", "/settings", {"cookie": rs_cookie}, None)
            compare_flow("settings-password-wrong-current-flash", py_settings_flash, rs_settings_flash)
            if "Текущий пароль неверен." not in py_settings_flash.text or "Текущий пароль неверен." not in rs_settings_flash.text:
                failures.append("settings-password-wrong-current-flash: message differs")
                print("FAIL settings-password-wrong-current-flash")
            rs_cookie = rust_cookie(rs_settings_flash)

            py_password_page = python_client.get("/password")
            rs_password_page = rust_request("GET", "/password", {"cookie": rs_cookie}, None)
            password_csrf_py = csrf_from_html(py_password_page.text)
            password_csrf_rs = csrf_from_html(rs_password_page.text)
            rs_cookie = rust_cookie(rs_password_page)
            py_short_password = python_client.post(
                "/password",
                data={
                    "current_password": PASSWORD,
                    "new_password": "short",
                    "csrf_token": password_csrf_py,
                },
                follow_redirects=False,
            )
            rs_short_password = rust_request(
                "POST",
                "/password",
                {"content-type": "application/x-www-form-urlencoded", "cookie": rs_cookie},
                urlencode({
                    "current_password": PASSWORD,
                    "new_password": "short",
                    "csrf_token": password_csrf_rs,
                }).encode(),
            )
            compare_flow("password-short-new-value", py_short_password, rs_short_password)
            rs_cookie = rust_cookie(rs_short_password)
            py_password_flash = python_client.get("/password")
            rs_password_flash = rust_request("GET", "/password", {"cookie": rs_cookie}, None)
            compare_flow("password-short-new-value-flash", py_password_flash, rs_password_flash)
            if "Новый пароль короче 12 символов." not in py_password_flash.text or "Новый пароль короче 12 символов." not in rs_password_flash.text:
                failures.append("password-short-new-value-flash: message differs")
                print("FAIL password-short-new-value-flash")
            rs_cookie = rust_cookie(rs_password_flash)

            py_same_password = python_client.post(
                "/password",
                data={
                    "current_password": PASSWORD,
                    "new_password": PASSWORD,
                    "csrf_token": password_csrf_py,
                },
                follow_redirects=False,
            )
            rs_same_password = rust_request(
                "POST",
                "/password",
                {"content-type": "application/x-www-form-urlencoded", "cookie": rs_cookie},
                urlencode({
                    "current_password": PASSWORD,
                    "new_password": PASSWORD,
                    "csrf_token": password_csrf_rs,
                }).encode(),
            )
            compare_flow("password-same-value", py_same_password, rs_same_password)
            rs_cookie = rust_cookie(rs_same_password)
            py_same_flash = python_client.get("/password")
            rs_same_flash = rust_request("GET", "/password", {"cookie": rs_cookie}, None)
            compare_flow("password-same-value-flash", py_same_flash, rs_same_flash)
            if "Новый пароль совпадает с текущим" not in py_same_flash.text or "Новый пароль совпадает с текущим" not in rs_same_flash.text:
                failures.append("password-same-value-flash: message differs")
                print("FAIL password-same-value-flash")
            rs_cookie = rust_cookie(rs_same_flash)

            py_success = python_client.post(
                "/settings",
                data={
                    "current_password": PASSWORD,
                    "new_password": "replacement-password-123",
                    "csrf_token": settings_csrf_py,
                },
                follow_redirects=False,
            )
            rs_success = rust_request(
                "POST",
                "/settings",
                {"content-type": "application/x-www-form-urlencoded", "cookie": rs_cookie},
                urlencode({
                    "current_password": PASSWORD,
                    "new_password": "replacement-password-123",
                    "csrf_token": settings_csrf_rs,
                }).encode(),
            )
            compare_flow("settings-password-change-success", py_success, rs_success)
            rs_cookie = rust_cookie(rs_success)

            py_new_login_page = python_client.get("/login")
            rs_new_login_page = rust_request("GET", "/login", {"cookie": rs_cookie}, None)
            compare_flow("password-change-clears-admin-session", py_new_login_page, rs_new_login_page)
            new_login_csrf_py = csrf_from_html(py_new_login_page.text)
            new_login_csrf_rs = csrf_from_html(rs_new_login_page.text)
            rs_cookie = rust_cookie(rs_new_login_page)
            py_new_login = python_client.post(
                "/login",
                data={
                    "login": "smoke-admin",
                    "password": "replacement-password-123",
                    "csrf_token": new_login_csrf_py,
                },
                follow_redirects=False,
            )
            rs_new_login = rust_request(
                "POST",
                "/login",
                {"content-type": "application/x-www-form-urlencoded", "cookie": rs_cookie},
                urlencode({
                    "login": "smoke-admin",
                    "password": "replacement-password-123",
                    "csrf_token": new_login_csrf_rs,
                }).encode(),
            )
            compare_flow("password-change-new-credential-login", py_new_login, rs_new_login)
            rs_cookie = rust_cookie(rs_new_login)

            password_states = []
            for database in (settings.database_path, args.rust_db):
                with sqlite3.connect(database) as connection:
                    password_hash, must_change = connection.execute(
                        "SELECT password_hash,must_change FROM administrator WHERE id=1"
                    ).fetchone()
                password_states.append((verify_password("replacement-password-123", password_hash), must_change))
            if password_states != [(True, 0), (True, 0)]:
                failures.append(f"password-change-sqlite-state: {password_states!r}")
                print("FAIL password-change-sqlite-state")
            else:
                print("PASS password-change-sqlite-state (both hashes verify; must_change=0)")

            def normalized_audit(path: Path) -> list[str]:
                if not path.exists():
                    return []
                return [
                    line.split(" ", 1)[1]
                    for line in path.read_text(encoding="utf-8").splitlines()
                    if line
                ]

            python_audit = normalized_audit(root / "python-audit.log")
            rust_audit = normalized_audit(args.rust_db.parent / "audit.log")
            if python_audit != rust_audit:
                failures.append(
                    "audit-log-parity: normalized Python and Rust records differ\n"
                    f"    Python: {python_audit!r}\n    Rust:   {rust_audit!r}"
                )
                print("FAIL audit-log-parity")
                print(f"  Python audit: {python_audit!r}")
                print(f"  Rust audit:   {rust_audit!r}")
            else:
                print(f"PASS audit-log-parity ({len(python_audit)} records)")

    total_cases = len(expanded_cases) + 120
    print(f"Differential HTTP cases: {total_cases - len(failures)}/{total_cases} passed")
    if failures:
        for failure in failures:
            print(f"DIFF: {failure}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
