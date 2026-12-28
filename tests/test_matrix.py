import runpy
from pathlib import Path

import pytest

matrix = runpy.run_path(str(Path(__file__).with_name("recovery_matrix.py")))[
    "run_matrix"
]


@pytest.mark.parametrize("mode,k,success", [("shamir", 2, 20), ("xor", 3, 5)])
def test_matrix(mode, k, success):
    rows = []
    state = []

    def request(parts):
        if len(parts) >= k:
            state.append(True)
        return bool(state)

    def locked():
        assert not state

    def verify():
        assert state

    matrix(mode, lambda i: i, request, verify, state.clear, locked, rows.append)
    assert len(rows) == 40
    assert sum(r["opened"] for r in rows) == success
    assert len({(r["mask"], r["block"]) for r in rows}) == 40


def test_unexpected_success_closes():
    closed = []
    with pytest.raises(RuntimeError):
        matrix(
            "xor",
            lambda i: i,
            lambda parts: True,
            lambda: None,
            lambda: closed.append(True),
            lambda: None,
            lambda _: None,
        )
    assert closed
