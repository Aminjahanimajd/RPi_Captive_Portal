"""Disposable laboratory keys only. Never log the shares or recovered key."""

import hmac, json, os, secrets
from pathlib import Path
from Crypto.Protocol.SecretSharing import Shamir
from Crypto.Util.strxor import strxor


def split(mode):
    key = secrets.token_bytes(32)
    if mode == "shamir":
        parts = Shamir.split(2, 3, key)
    elif mode == "xor":
        a, b = secrets.token_bytes(32), secrets.token_bytes(32)
        parts = list(enumerate([a, b, strxor(strxor(a, b), key)], 1))
    else:
        raise ValueError("unknown scheme")
    manifest = {"scheme": mode, "generation": secrets.token_hex(16)}
    manifest["check"] = hmac.digest(
        key, (mode + manifest["generation"]).encode(), "sha256"
    ).hex()
    return (
        key,
        manifest,
        [
            {"generation": manifest["generation"], "index": i, "value": value.hex()}
            for i, value in parts
        ],
    )


def recover(manifest, shares):
    mode = manifest["scheme"]
    minimum = {"xor": 3, "shamir": 2}[mode]
    if not minimum <= len(shares) <= 3:
        raise ValueError("insufficient or excess shares")
    parts = {}
    for record in shares:
        i = record["index"]
        if (
            type(i) != int
            or i not in (1, 2, 3)
            or i in parts
            or record["generation"] != manifest["generation"]
        ):
            raise ValueError("invalid share set")
        value = bytes.fromhex(record["value"])
        if len(value) != 32:
            raise ValueError("bad share length")
        parts[i] = value
    if mode == "xor":
        key = strxor(strxor(parts[1], parts[2]), parts[3])
    else:
        items = list(parts.items())
        key = Shamir.combine(items[:2])
        if len(items) == 3 and not hmac.compare_digest(key, Shamir.combine(items[1:])):
            raise ValueError("inconsistent shares")
    check = hmac.digest(key, (mode + manifest["generation"]).encode(), "sha256").hex()
    if not hmac.compare_digest(check, manifest["check"]):
        raise ValueError("wrong key")
    return key


def save(path, data):
    with os.fdopen(
        os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w"
    ) as stream:
        json.dump(data, stream)


def provision(directory, mode):
    directory = Path(directory)
    directory.mkdir(mode=0o700)
    key, manifest, shares = split(mode)
    for share in shares:
        save(directory / f"holder-{share['index']}.json", share)
    save(directory / "manifest.json", manifest)
    return key
