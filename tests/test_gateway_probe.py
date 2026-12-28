import hashlib
import json
from pathlib import Path
import runpy
import time


def test_loopback_switch(tmp_path):
    probe = runpy.run_path(str(Path(__file__).with_name("gateway_probe.py")))["probe"]
    policy = tmp_path / "policy.json"
    policy.write_text(
        json.dumps(
            dict(
                hosts=["primary", "standby"],
                expires=int(time.time()) + 60,
                files={"reading.txt": hashlib.sha256(b"sample").hexdigest()},
            )
        )
    )
    closed = set()
    calls = []

    def fetch(host, name):
        calls.append(host)
        if host in closed:
            raise OSError("closed")
        return b"sample"

    result = probe(policy, closed.add, fetch)
    assert [row["http"] for row in result["checks"]] == [200, 200, 403, 200, 503]
    assert calls == [
        "primary",
        "primary",
        "standby",
        "primary",
        "standby",
        "primary",
        "standby",
    ]
    assert result["log"] == ["register", "primary_read", "standby_read", "standby_read"]
