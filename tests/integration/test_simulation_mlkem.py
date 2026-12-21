"""The real experiment: server in its own process, ML-KEM-768 from OpenSSL (fast) or the DSL (slow)."""

import json

import pytest

from cipherlab.backends.openssl import find_openssl
from cipherlab.cli.main import main
from cipherlab.simulation.experiment import run_experiment

needs_openssl = pytest.mark.skipif(find_openssl() is None, reason="OpenSSL 3.5+ not available")


@needs_openssl
def test_openssl_experiment():
    report = run_experiment("openssl", trials=3, warmup=1, seed=1, timeout=30)
    s = report.summary
    assert s["success_rate"] == 1.0 and s["trials"] == 3 and s["warmup_left_out"] == 1
    assert report.setup["server"]["name"] == "openssl" and report.setup["local_server"]
    assert all("encaps" in t and t["server_status"] == "completed" for t in report.trials)
    assert s["bytes"] == {"client -> server": 1230, "server -> client": 1099}
    assert {"keygen wall", "encaps wall", "decaps wall", "total wall"} <= set(s["times_ms"])


@needs_openssl
def test_cli_simulate(capsys, tmp_path):
    out = tmp_path / "sim.json"
    assert main(["simulate", "--backend", "openssl", "--trials", "2", "--json", str(out)]) == 0
    assert "success rate 100%" in capsys.readouterr().out
    assert len(json.loads(out.read_text())["trials"]) == 3   # 2 measured + 1 warm-up


@pytest.mark.slow
def test_dsl_experiment():
    report = run_experiment("dsl", trials=1, warmup=0, seed=1)
    assert report.summary["success_rate"] == 1.0
    assert report.setup["server"]["name"] == "cipherlab-dsl"
