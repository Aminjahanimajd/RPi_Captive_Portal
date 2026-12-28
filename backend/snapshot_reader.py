"""Fixed read-only helper for a trusted SSH connection to a mounted lab snapshot."""

import json
import os
import re
import sys
from pathlib import Path

ROOT = Path("/var/lib/portal-quorum-lab/secure_store")
MAPPER = Path("/dev/mapper/portal-quorum-lab")
LIMIT = 2 * 1024 * 1024


def valid(name):
    return isinstance(name, str) and re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9._-]{0,126}", name
    )


def read(name):
    if not valid(name) or not MAPPER.is_block_device() or not ROOT.is_mount():
        raise ValueError("Invalid snapshot")
    with open(
        ROOT / name,
        "rb",
        opener=lambda path, flags: os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK),
    ) as f:
        import stat

        info = os.fstat(f.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_dev != MAPPER.stat().st_rdev
            or info.st_size > LIMIT
            or not os.fstatvfs(f.fileno()).f_flag & os.ST_RDONLY
        ):
            raise ValueError("Unverified file or volume")
        return f.read(LIMIT + 1)


if __name__ == "__main__":
    sys.stdout.buffer.write(read(json.loads(sys.stdin.buffer.readline(256))))
