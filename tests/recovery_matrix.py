"""Exercise an already provisioned, disposable lab volume through operator callbacks."""

import random
import time


def run_matrix(scheme, fetch, request, verify, close, check_closed, record, repeats=5):
    """Callbacks must raise on transport failures. False means an explicit denial."""
    threshold = {"xor": 3, "shamir": 2}[scheme]
    rng = random.Random(2812)
    for block in range(repeats):
        for mask in rng.sample(range(8), 8):
            check_closed()
            started = time.monotonic()
            shares = [fetch(index) for index in (1, 2, 3) if mask & (1 << (index - 1))]
            staged = time.monotonic()
            try:
                opened = request(shares)
            finally:
                shares.clear()
            end = time.monotonic()
            if opened:
                try:
                    verify()
                finally:
                    close()
            check_closed()
            if opened is not (mask.bit_count() >= threshold):
                raise RuntimeError("Unexpected recovery decision")
            record(
                dict(
                    scheme=scheme,
                    block=block,
                    mask=mask,
                    opened=opened,
                    fetch_ms=round((staged - started) * 1000, 3),
                    request_ms=round((end - staged) * 1000, 3),
                )
            )
