"""Central authorization, automatic failover between pre-approved read-only snapshots."""

import hashlib
import json
import re
import subprocess
import threading
import time
from pathlib import Path
from snapshot_reader import LIMIT, valid


def fetch(host, name):
    with subprocess.Popen(
        [
            "ssh",
            "-T",
            "-oBatchMode=yes",
            "-oStrictHostKeyChecking=yes",
            "-oConnectTimeout=2",
            host,
            "python3 -I /opt/portal/snapshot_reader.py",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ) as proc:
        watchdog = threading.Timer(4, proc.kill)
        watchdog.start()
        try:
            proc.stdin.write(json.dumps(name).encode() + b"\n")
            proc.stdin.close()
            data = proc.stdout.read(LIMIT + 1)
            if len(data) > LIMIT:
                raise OSError("Oversize storage response")
            if proc.wait(timeout=4):
                raise OSError("Read failed")
            return data
        finally:
            watchdog.cancel()
            if proc.poll() is None:
                proc.kill()


class ReadPool:
    def __init__(self, path, transport=fetch):
        self.path = Path(path)
        self.transport = transport
        self.capacity = threading.BoundedSemaphore(4)

    def manifest(self):
        with self.path.open("rb") as f:
            data = f.read(65537)
        if len(data) > 65536:
            raise ValueError("Oversize policy")
        m = json.loads(data)
        hosts = m.get("hosts") if isinstance(m, dict) else None
        if (
            not isinstance(hosts, list)
            or len(hosts) != 2
            or not all(
                isinstance(h, str)
                and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,63}", h)
                for h in hosts
            )
            or hosts[0] == hosts[1]
        ):
            raise ValueError("Invalid host aliases")
        if type(m.get("expires")) is not int or time.time() >= m["expires"]:
            raise ValueError("Expired snapshot")
        files = m.get("files")
        if not isinstance(files, dict) or not files:
            raise ValueError("Missing files")
        for name, digest in files.items():
            if (
                not valid(name)
                or not isinstance(digest, str)
                or not re.fullmatch("[0-9a-f]{64}", digest)
            ):
                raise ValueError("Invalid snapshot entry")
        return m

    def get(self, name):
        m = self.manifest()
        if name not in m["files"]:
            raise KeyError(name)
        if not self.capacity.acquire(blocking=False):
            raise ValueError("Busy")
        try:
            for index, host in enumerate(m["hosts"]):
                try:
                    data = self.transport(host, name)
                except (OSError, subprocess.SubprocessError):
                    continue
                if (
                    len(data) <= LIMIT
                    and hashlib.sha256(data).hexdigest() == m["files"][name]
                ):
                    if self.manifest() != m:
                        raise ValueError("Snapshot changed")
                    return data, index
            raise ValueError("No matching snapshot")
        finally:
            self.capacity.release()
