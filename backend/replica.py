"""Check a closed lab image and its trusted manifest before a read-only restore."""

import hashlib
import hmac
import json
import stat
from pathlib import Path


def fingerprint(folder: Path, expected_bytes=128 * 1024 * 1024):
    digest = hashlib.sha256()
    for name in ("manifest.json", "lab.img"):
        path = folder / name
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("Expected regular snapshot files")
        if name == "manifest.json":
            if not 0 < info.st_size <= 4096:
                raise ValueError("Invalid manifest length")
            manifest = json.loads(path.read_bytes())
            if set(manifest) != {"scheme", "generation", "check"}:
                raise ValueError("Unexpected manifest fields")
        elif info.st_size != expected_bytes:
            raise ValueError("Unexpected image length")
        digest.update(info.st_size.to_bytes(8, "big"))
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        after = path.lstat()
        if (info.st_ino, info.st_size, info.st_mtime_ns) != (
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
        ):
            raise ValueError("Snapshot changed during read")
    return digest.hexdigest()


def verify(folder, expected):
    if not hmac.compare_digest(fingerprint(folder), expected):
        raise ValueError("Snapshot mismatch")
