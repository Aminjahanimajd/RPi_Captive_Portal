"""Check a live loopback gateway with a disposable DB and a six-byte fixture.

Use an operator-owned policy for reading.txt. Pass a callback to close each
lab volume, or use the interactive prompts. No privileged operations run here.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import secrets
import sys
import tempfile
import threading
from unittest.mock import patch

import requests
from werkzeug.serving import make_server

BACKEND = Path(__file__).resolve().parents[1] / "backend"


def probe(policy, close, transport=None):
    results = []
    password = secrets.token_urlsafe(24)
    mac = "02:00:00:00:00:01"
    with (
        tempfile.TemporaryDirectory() as tmp,
        patch.object(sys, "path", [str(BACKEND), *sys.path]),
        patch.dict(
            os.environ,
            PORTAL_READ_POLICY=str(policy),
            ADMIN_USERNAME="owner",
            ADMIN_PASSWORD=password,
            DATABASE=str(Path(tmp) / "test.db"),
            DATA_DIR=tmp,
            SECRET_KEY=secrets.token_hex(32),
        ),
    ):
        module = runpy.run_path(str(BACKEND / "app.py"))
        module["init_db"]()
        store = module["READ_POOL"]
        config = store.manifest()
        if config["files"] != {"reading.txt": hashlib.sha256(b"sample").hexdigest()}:
            raise ValueError("Use the disposable sample fixture only")
        if transport is not None:
            store.transport = transport
        app = module["app"]
        with (
            make_server("127.0.0.1", 0, app) as server,
            requests.Session() as client,
            requests.Session() as owner,
        ):
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            base = f"http://127.0.0.1:{server.server_port}"
            client.trust_env = owner.trust_env = False
            client.headers["X-Client-MAC"] = mac
            owner.headers["X-Client-MAC"] = "02:00:00:00:00:02"

            def post(session, url, expected, **data):
                with session.post(
                    base + url, data=data, allow_redirects=False, timeout=12
                ) as res:
                    if res.status_code != expected:
                        raise RuntimeError(f"Unexpected POST status {res.status_code}")

            def check(label, code):
                with client.get(
                    base + "/api/files/reading.txt", timeout=12, allow_redirects=False
                ) as res:
                    if res.status_code != code or (
                        code == 200 and res.content != b"sample"
                    ):
                        raise RuntimeError(f"{label} failed, HTTP {res.status_code}")
                    if "no-store" not in res.headers.get("Cache-Control", ""):
                        raise RuntimeError("Missing cache protection")
                    results.append(dict(step=label, http=code))

            try:
                post(
                    client,
                    "/portal/register",
                    302,
                    username="student",
                    password=password,
                )
                post(owner, "/portal/login", 302, username="owner", password=password)
                check("both mounted", 200)
                close("primary")
                check("primary closed", 200)
                post(owner, f"/admin/devices/{mac}/revoke", 200)
                check("revoked", 403)
                post(owner, f"/admin/devices/{mac}/authorize", 200)
                check("reauthorized", 200)
                close("standby")
                check("both closed", 503)
                with app.app_context():
                    log = [
                        r[0]
                        for r in module["get_db"]().execute(
                            "SELECT action FROM access_log WHERE device_mac=? ORDER BY rowid",
                            (mac,),
                        )
                    ]
                if log != ["register", "primary_read", "standby_read", "standby_read"]:
                    raise RuntimeError("Unexpected audit sequence")
                return dict(checks=results, log=log)
            finally:
                server.shutdown()
                worker.join()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("policy", type=Path)
    args = parser.parse_args()
    result = probe(
        args.policy,
        lambda role: input(f"Close the {role} lab volume, then press Enter. "),
    )
    print(json.dumps(result, indent=2))
