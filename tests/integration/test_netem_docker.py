"""Step 5 for real: two containers with tc netem (slow; skipped when Docker is not running)."""

import subprocess

import pytest

from cipherlab.simulation.netem import run_netem


def docker_running() -> bool:
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


@pytest.mark.slow
@pytest.mark.skipif(not docker_running(), reason="Docker is not running")
def test_delay_adds_three_round_trips(tmp_path):
    combined, _ = run_netem("openssl", {"baseline": "", "delay-20ms": "delay 20ms"},
                            trials=3, warmup=1, seed=1, out=tmp_path)
    base = combined["conditions"]["baseline"]["summary"]
    slow = combined["conditions"]["delay-20ms"]["summary"]
    assert base["success_rate"] == slow["success_rate"] == 1.0
    added = slow["times_ms"]["total wall"]["median"] - base["times_ms"]["total wall"]["median"]
    # connect + EK/CT + FIN/OK = 3 round trips of 2 x 20 ms
    assert 110 <= added <= 160
    assert (tmp_path / "delay-20ms.client.qdisc").read_text().count("delay 20ms") == 1
