import itertools, sys
from pathlib import Path
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from quorum import split, recover, provision


@pytest.mark.parametrize("mode,k", [("shamir", 2), ("xor", 3)])
def test_combinations(mode, k):
    key, m, s = split(mode)
    for n in range(4):
        for group in itertools.combinations(s, n):
            if n >= k:
                assert recover(m, group) == key
            else:
                with pytest.raises(ValueError):
                    recover(m, group)
    for bad in [
        s[0],
        split(mode)[2][2],
        dict(s[2], value="00" * 32),
        dict(s[2], value="01"),
    ]:
        with pytest.raises(ValueError):
            recover(m, [*s[:2], bad])


def test_no_overwrite(tmp_path):
    path = tmp_path / "lab"
    provision(path, "shamir")
    assert len(list(path.iterdir())) == 4
    with pytest.raises(FileExistsError):
        provision(path, "xor")


def test_lab_mode(monkeypatch, tmp_path):
    import runpy

    monkeypatch.setenv("PORTAL_VOLUME_LAB", "1")
    monkeypatch.setenv("ADMIN_PASSWORD", "fixture-only")
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    module = runpy.run_path(str(Path(__file__).resolve().parents[1] / "backend/app.py"))
    client = module["app"].test_client()
    assert client.get("/federation/info").status_code == 404
    assert client.post("/federation/request-shard").status_code == 404
    monkeypatch.setattr(Path, "is_mount", lambda self: False)
    assert not module["federation"].get_status()["is_mounted"]
