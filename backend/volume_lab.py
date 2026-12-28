"""Run as root on the isolated Linux lab host. Never takes a target device."""

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

from quorum import provision, recover
from replica import fingerprint, verify

ROOT = Path("/var/lib/portal-quorum-lab")
IMAGE = ROOT / "lab.img"
NAME = "portal-quorum-lab"
MAPPER = Path("/dev/mapper") / NAME
MOUNT = ROOT / "secure_store"


def run(*args, key=None):
    subprocess.run(args, input=key, check=True, timeout=90)


def create(mode):
    key = provision(ROOT, mode)
    MOUNT.mkdir(mode=0o700)
    with IMAGE.open("xb") as f:
        f.truncate(128 * 1024 * 1024)
    run(
        "cryptsetup",
        "luksFormat",
        "--type",
        "luks2",
        "--batch-mode",
        "--pbkdf-memory",
        "65536",
        "--key-file",
        "-",
        IMAGE,
        key=key,
    )
    unlock(key, True)


def unlock(key, new=False, readonly=False):
    if new and readonly:
        raise ValueError("Cannot format a replica")
    options = ["--readonly"] if readonly else []
    run("cryptsetup", "open", *options, "--key-file", "-", IMAGE, NAME, key=key)
    try:
        if new:
            run("mkfs.ext4", "-q", MAPPER)
        run(
            "mount",
            "-o",
            ("ro,noload," if readonly else "") + "nodev,nosuid,noexec",
            MAPPER,
            MOUNT,
        )
    except Exception:
        run("cryptsetup", "close", NAME)
        raise


def main():
    p = argparse.ArgumentParser()
    p.add_argument(
        "action", choices=["create", "open", "close", "fingerprint", "restore"]
    )
    p.add_argument("--scheme", choices=["shamir", "xor"], default="shamir")
    p.add_argument("--expected")
    args = p.parse_args()
    if sys.platform != "linux" or os.geteuid() != 0:
        p.error("Linux root required")
    os.umask(0o077)
    if args.action in ("fingerprint", "restore"):
        if MOUNT.is_mount() or MAPPER.exists():
            p.error("Close the volume before snapshot operations")
        if args.action == "fingerprint":
            print(fingerprint(ROOT))
            return
        if not args.expected:
            p.error("Supply the trusted source fingerprint")
        verify(ROOT, args.expected)
    if args.action == "create":
        create(args.scheme)
    elif args.action == "close":
        if MOUNT.is_mount():
            run("umount", MOUNT)
        run("cryptsetup", "close", NAME)
    else:
        if not IMAGE.is_file() or IMAGE.is_symlink():
            p.error("missing lab image")
        try:
            raw = sys.stdin.buffer.read(4097)
            if len(raw) > 4096:
                raise ValueError
            shares = json.loads(raw)
            if not isinstance(shares, list):
                raise ValueError
            key = recover(json.loads((ROOT / "manifest.json").read_text()), shares)
        except (ValueError, TypeError, KeyError, IndexError):
            p.error("invalid recovery input")
        unlock(key, readonly=args.action == "restore")


if __name__ == "__main__":
    main()
