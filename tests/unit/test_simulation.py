"""Client-server protocol and statistics, with a fast fake KEM and the server in a thread."""

import hashlib
import io
import json
import socket
import threading
import time

import pytest

from cipherlab.algorithms.mlkem import ML_KEM_768
from cipherlab.backends import BackendInfo, InvalidInputError
from cipherlab.simulation.client import run_trial, send_quit
from cipherlab.simulation.experiment import _merge, cpu_clock_step_ms, percentile, summarise
from cipherlab.simulation.measure import Randomness, measure
from cipherlab.simulation.server import serve


def shake(data: bytes, n: int) -> bytes:
    return hashlib.shake_256(data).digest(n)


class FakeKEM:
    """Has ML-KEM-768's sizes but no real cryptography: c starts with m, dk starts with ek."""

    spec = ML_KEM_768
    info = BackendInfo("fake", "0", "python")

    def __init__(self, mode: str = ""):
        self.mode = mode

    def run(self, operation, x):
        if operation == "keygen":
            ek = shake(x["d"], 1184)
            return {"ek": ek, "dk": ek + shake(x["z"], 2400 - 1184)}
        if operation == "encaps":
            if self.mode == "reject":
                raise InvalidInputError("bad ek")
            if self.mode == "slow":
                time.sleep(1)
            return {"k": hashlib.sha3_256(x["m"] + x["ek"]).digest(), "c": x["m"] + shake(x["ek"], 1056)}
        k = hashlib.sha3_256(x["c"][:32] + x["dk"][:1184]).digest()
        return {"k": bytes(32) if self.mode == "wrong_k" else k}


@pytest.fixture
def server():
    """Start a server thread; yields a function that returns (address, server log lines)."""
    started = []

    def start(backend):
        listener = socket.create_server(("127.0.0.1", 0))
        log = io.StringIO()
        thread = threading.Thread(target=serve, args=(backend, listener, log),
                                  kwargs={"randomness": Randomness(1), "timeout": 5}, daemon=True)
        thread.start()
        started.append((listener, thread))
        address = listener.getsockname()[:2]

        def finish():
            send_quit(address)
            thread.join(5)
            return [json.loads(line) for line in log.getvalue().splitlines()]
        return address, finish

    yield start
    for listener, _ in started:
        listener.close()


def test_completed_exchange_counts_bytes_and_keeps_secrets_out(server):
    address, finish = server(FakeKEM())
    rnd = Randomness(1)
    record = run_trial(FakeKEM(), address, 0, randomness=rnd, timeout=5)
    log = finish()
    assert record["status"] == "completed"
    # EK: 5 + 4 + 1184, FIN: 5 + 32 / CT: 5 + 1088, OK: 5 + 1
    assert (record["bytes_sent"], record["bytes_received"]) == (1230, 1099)
    assert log[0]["server"]["name"] == "fake"
    assert log[1]["status"] == "completed" and "wall_ns" in log[1]["encaps"]
    dumped = json.dumps([record, log])
    for name in ("d", "z", "m"):
        assert rnd.bytes(0, name).hex() not in dumped


def test_different_keys_fail_on_both_sides(server):
    address, finish = server(FakeKEM())
    record = run_trial(FakeKEM("wrong_k"), address, 0, randomness=Randomness(1), timeout=5)
    log = finish()
    assert record["status"] == "failed" and record["error"] == "key confirmation: different keys"
    assert log[1]["status"] == "failed"


def test_rejected_key_is_reported(server):
    address, finish = server(FakeKEM("reject"))
    record = run_trial(FakeKEM(), address, 0, randomness=Randomness(1), timeout=5)
    log = finish()
    assert record["status"] == "failed"
    assert "encaps failed: InvalidInputError" in record["error"]
    assert log[1]["error"] == "encaps: InvalidInputError"


def test_slow_server_times_out(server):
    address, finish = server(FakeKEM("slow"))
    record = run_trial(FakeKEM(), address, 0, randomness=Randomness(1), timeout=0.2)
    assert record["status"] == "timed out"
    finish()


def test_percentile_is_nearest_rank():
    assert percentile(list(range(1, 101)), 95) == 95
    assert percentile(list(range(1, 21)), 95) == 19
    assert percentile([4, 1, 3, 2], 50) == 2
    assert percentile([7], 95) == 7


def test_summary_leaves_out_warmup_and_counts_statuses():
    def t(n, status, wall):
        return {"trial": n, "status": status, "total": {"wall_ns": wall}, "bytes_sent": 10, "bytes_received": 20}
    trials = [t(0, "completed", 9e9), t(1, "completed", 1e6), t(2, "completed", 3e6), t(3, "timed out", 5e6)]
    s = summarise(trials, warmup=1)
    assert (s["trials"], s["warmup_left_out"]) == (3, 1)
    assert s["status"] == {"completed": 2, "failed": 0, "timed out": 1}
    assert s["success_rate"] == pytest.approx(2 / 3)
    assert s["times_ms"]["total wall"]["median"] == 1.0   # the 9 s warm-up is not counted
    assert s["bytes"] == {"client -> server": 10, "server -> client": 20}


def test_server_failure_overrides_client_success():
    records = [{"trial": 0, "status": "completed"}]
    _merge(records, [{"trial": 0, "status": "failed", "error": "x", "encaps": {"wall_ns": 1}}])
    assert records[0]["status"] == "failed" and records[0]["error"] == "server: x"
    assert records[0]["encaps"] == {"wall_ns": 1}


def test_randomness_is_repeatable_only_with_a_seed():
    a, b = Randomness(5), Randomness(5)
    assert a.bytes(3, "d") == b.bytes(3, "d") != a.bytes(4, "d") != a.bytes(3, "z")
    assert Randomness().bytes(0, "d") != Randomness().bytes(0, "d")


def test_measure_reports_time_and_memory():
    result, stats = measure(lambda: bytes(200_000), memory=True)
    assert len(result) == 200_000
    assert stats["wall_ns"] >= 0 and stats["peak_bytes"] >= 200_000
    assert cpu_clock_step_ms() > 0


def test_other_time_is_taken_per_trial():
    # Compute time varies a lot between trials; the network part (2 ms) does not.
    def t(n, ops_ms):
        steps = {k: {"wall_ns": int(ms * 1e6)} for k, ms in zip(("keygen", "encaps", "decaps"), ops_ms)}
        return {"trial": n, "status": "completed", "total": {"wall_ns": int((sum(ops_ms) + 2) * 1e6)},
                "bytes_sent": 1, "bytes_received": 1, **steps}
    s = summarise([t(0, (100, 900, 100)), t(1, (900, 100, 100)), t(2, (100, 100, 900))])
    assert s["times_ms"]["other wall"]["median"] == pytest.approx(2.0)
    # the old way, median total minus the medians of the steps, would say 1102 - 300 = 802 ms
