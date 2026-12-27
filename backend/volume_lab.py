"""Run as root on the isolated Linux lab host. Never takes a target device."""

import argparse, json, os, subprocess, sys
from pathlib import Path
from quorum import provision, recover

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


def unlock(key, new=False):
    run("cryptsetup", "open", "--key-file", "-", IMAGE, NAME, key=key)
    try:
        if new:
            run("mkfs.ext4", "-q", MAPPER)
        run("mount", "-o", "nodev,nosuid,noexec", MAPPER, MOUNT)
    except Exception:
        run("cryptsetup", "close", NAME)
        raise


def main():
    p = argparse.ArgumentParser()
    p.add_argument("action", choices=["create", "open", "close"])
    p.add_argument("--scheme", choices=["shamir", "xor"], default="shamir")
    args = p.parse_args()
    if sys.platform != "linux" or os.geteuid() != 0:
        p.error("Linux root required")
    os.umask(0o077)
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
            shares = json.loads(sys.stdin.buffer.read(4097))
            key = recover(json.loads((ROOT / "manifest.json").read_text()), shares)
        except (ValueError, TypeError, KeyError, IndexError):
            p.error("invalid recovery input")
        unlock(key)


if __name__ == "__main__":
    main()
