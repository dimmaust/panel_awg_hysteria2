#!/usr/bin/env python3
"""Deterministic Unix-socket fixture for isolated Rust panel integration tests."""

from __future__ import annotations

import json
import os
from pathlib import Path
import socketserver
import sys


SOCKET_PATH = Path(sys.argv[1])
LOG_PATH = Path(os.environ["MOCK_AGENT_LOG"])


class Handler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        line = self.rfile.readline(1024 * 1024)
        if not line:
            return
        try:
            request = json.loads(line)
        except (UnicodeDecodeError, json.JSONDecodeError):
            response = {"error": "malformed request"}
        else:
            with LOG_PATH.open("a", encoding="utf-8") as log:
                log.write(json.dumps(request, ensure_ascii=False, sort_keys=True) + "\n")
            operation = request.get("operation")
            if operation == "create" and request.get("name") == "rollback-create":
                response = {
                    "name": "rollback-create",
                    "public_key": "rollback-public-key",
                    "address": "10.66.0.250",
                    "config": "[Interface]\nPrivateKey = fixture\n",
                }
            elif operation == "delete" and request.get("public_key") == "rollback-public-key":
                response = {"ok": True}
            elif operation == "disable" and request.get("public_key") == "rollback-update-key":
                response = {"ok": True}
            elif operation == "create" and request.get("name") == "diff-awg-success":
                response = {
                    "name": "diff-awg-success",
                    "public_key": "diff-awg-success-key",
                    "address": "10.66.0.253",
                    "config": "[Interface]\nPrivateKey = success-fixture\n",
                }
            elif operation in {"enable", "disable", "delete"} and request.get("public_key") == "diff-awg-success-key":
                response = {"ok": True}
            elif operation == "hy2_kick" and request.get("names") == ["diff-hy2-success"]:
                response = {"ok": True}
            elif operation == "f2b" and request.get("ip") == "203.0.113.10":
                response = {"banned": 7}
            elif operation == "f2b" and request.get("action") == "unban" and request.get("ip") == "203.0.113.11":
                response = {"ok": True}
            elif operation == "mtproto_create" and request.get("name") == "diff-mt-ok":
                response = {
                    "user": {"name": "diff-mt-ok", "enabled": True, "in_runtime": True},
                    "secret": "one-time-mt-secret",
                    "revision": "mt-rev-create",
                }
            elif operation == "mtproto_action" and request.get("name") == "diff-mt-ok":
                response = {
                    "action": request.get("action"),
                    "name": "diff-mt-ok",
                    "user": {"name": "diff-mt-ok", "enabled": request.get("action") != "disable"},
                    "revision": f"mt-rev-{request.get('action')}",
                }
            elif operation == "mtproto_domain" and request.get("domain") == "new.example.org":
                response = {
                    "domain": "new.example.org",
                    "pool": ["old.example.org"],
                    "reload": {"state": "succeeded", "reload_id": "reload-fixture"},
                }
            elif operation == "mtproto_pool" and request.get("domains") == ["older.example.org", "oldest.example.org"]:
                response = {
                    "domain": "new.example.org",
                    "pool": ["older.example.org", "oldest.example.org"],
                    "reload": {"state": "succeeded", "reload_id": "reload-fixture-2"},
                }
            else:
                response = {"error": "host-side adapter is unavailable"}
        self.wfile.write(json.dumps(response, ensure_ascii=False).encode("utf-8") + b"\n")
        self.wfile.flush()


class Server(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True


def main() -> None:
    SOCKET_PATH.parent.mkdir(parents=True, exist_ok=True)
    SOCKET_PATH.unlink(missing_ok=True)
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    LOG_PATH.write_text("", encoding="utf-8")
    with Server(str(SOCKET_PATH), Handler) as server:
        server.serve_forever(poll_interval=0.1)


if __name__ == "__main__":
    main()
