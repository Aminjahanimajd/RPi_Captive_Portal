import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
import replica
import volume_lab


def test_snapshot_change(tmp_path):
    (tmp_path / "manifest.json").write_text(
        '{"scheme":"shamir","generation":"test","check":"test"}'
    )
    image = tmp_path / "lab.img"
    image.write_bytes(b"1234")
    digest = replica.fingerprint(tmp_path, 4)
    image.write_bytes(b"1235")
    assert replica.fingerprint(tmp_path, 4) != digest
    with pytest.raises(ValueError):
        replica.fingerprint(tmp_path)
    (tmp_path / "manifest.json").write_text("{}")
    with pytest.raises(ValueError):
        replica.fingerprint(tmp_path, 4)


def test_replica_mapping_and_filesystem_readonly(monkeypatch):
    commands = []
    monkeypatch.setattr(
        volume_lab, "run", lambda *args, **kwargs: commands.append(args)
    )
    volume_lab.unlock(b"fixture", readonly=True)
    assert "--readonly" in commands[0]
    assert "ro" in commands[1][2].split(",") and "noload" in commands[1][2].split(",")


def test_failed_mount_closes_mapping(monkeypatch):
    commands = []

    def command(*args, **kwargs):
        commands.append(args)
        if args[0] == "mount":
            raise RuntimeError("fixture")

    monkeypatch.setattr(volume_lab, "run", command)
    with pytest.raises(RuntimeError):
        volume_lab.unlock(b"fixture", readonly=True)
    assert commands[-1] == ("cryptsetup", "close", volume_lab.NAME)
