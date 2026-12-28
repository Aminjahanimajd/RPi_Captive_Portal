"""Check the real lab mount over local HTTP with a temporary portal database."""

import os
import secrets
import sys
import tempfile
import threading
from pathlib import Path

import requests
from werkzeug.serving import make_server


def probe(expected):
    if expected not in (200, 503):
        raise ValueError("expected 200 or 503")
    with tempfile.TemporaryDirectory() as d:
        password = secrets.token_urlsafe(24)
        os.environ.update(
            PORTAL_VOLUME_LAB="1",
            ADMIN_USERNAME="owner",
            ADMIN_PASSWORD=password,
            DATABASE=d + "/db",
            DATA_DIR=d,
        )
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
        from app import app, init_db

        init_db()
        server = make_server("127.0.0.1", 0, app)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{server.server_port}"
            client = requests.Session()
            admin = requests.Session()
            mac = "02:00:00:00:00:01"
            client.headers.update({"X-Client-MAC": mac})
            admin.headers.update({"X-Client-MAC": "02:00:00:00:00:02"})
            path = url + "/api/files/reading.txt"

            def read():
                return client.get(path, timeout=4, allow_redirects=False)

            assert read().status_code == 302
            assert (
                client.post(
                    url + "/portal/register",
                    data={"username": "student", "password": password},
                    allow_redirects=False,
                    timeout=5,
                ).status_code
                == 302
            )
            result = read()
            assert result.status_code == expected, result.status_code
            if expected == 200:
                assert result.content == b"sample"
                assert (
                    admin.post(
                        url + "/portal/login",
                        data={"username": "owner", "password": password},
                        allow_redirects=False,
                        timeout=5,
                    ).status_code
                    == 302
                )
                for action, code in [("revoke", 403), ("authorize", 200)]:
                    assert (
                        admin.post(
                            url + "/admin/devices/" + mac + "/" + action, timeout=4
                        ).status_code
                        == 200
                    )
                    assert read().status_code == code
                    if action == "revoke":
                        client.get(url + "/logout", timeout=4)
                        response = client.post(
                            url + "/portal/login",
                            data={"username": "student", "password": password},
                            allow_redirects=False,
                            timeout=5,
                        )
                        assert response.status_code == 302
                        assert read().status_code == 403
            print("verified", expected)
        finally:
            server.shutdown()
            thread.join()
            server.server_close()


if __name__ == "__main__":
    probe(int(sys.argv[1]))
