"""Check the read-only helper on a fixture with mocked mount metadata."""

import os
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import pytest

spec = importlib.util.spec_from_file_location(
    "reader", Path(__file__).resolve().parents[1] / "backend/snapshot_reader.py"
)
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)


@pytest.mark.skipif(os.name != "posix", reason="Linux mount flags required")
def test_open_and_reject_writable_or_symlink(tmp_path, monkeypatch):
    file = tmp_path / "file.txt"
    file.write_bytes(b"fixture")
    (tmp_path / "alias").symlink_to(file)
    monkeypatch.setattr(reader, "ROOT", tmp_path)
    monkeypatch.setattr(
        reader,
        "MAPPER",
        SimpleNamespace(
            is_block_device=lambda: True,
            stat=lambda: SimpleNamespace(st_rdev=file.stat().st_dev),
        ),
    )
    monkeypatch.setattr(Path, "is_mount", lambda self: True)
    monkeypatch.setattr(os, "fstatvfs", lambda fd: SimpleNamespace(f_flag=os.ST_RDONLY))
    assert reader.read("file.txt") == b"fixture"
    with pytest.raises(OSError):
        reader.read("alias")
    with pytest.raises(ValueError):
        reader.read("../file.txt")
    monkeypatch.setattr(os, "fstatvfs", lambda fd: SimpleNamespace(f_flag=0))
    with pytest.raises(ValueError):
        reader.read("file.txt")


def test_transport_limits(monkeypatch):
    import sys
    import subprocess

    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "backend"))
    from read_pool import fetch

    original = subprocess.Popen

    def adapter(argv, **kwargs):
        assert argv[:2] == ["ssh", "-T"]
        assert "-oStrictHostKeyChecking=yes" in argv
        assert "-oBatchMode=yes" in argv
        return original([sys.executable, "-c", script], **kwargs)

    monkeypatch.setattr(subprocess, "Popen", adapter)
    script = 'import sys,json;assert json.load(sys.stdin)=="file.txt";sys.stdout.buffer.write(b"ok")'
    assert fetch("test", "file.txt") == b"ok"
    script = 'import sys;sys.stdout.buffer.write(b"x"*2200000)'
    with pytest.raises(OSError):
        fetch("test", "file.txt")
    script = "raise SystemExit(1)"
    with pytest.raises(OSError):
        fetch("test", "file.txt")
