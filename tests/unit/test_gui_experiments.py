"""Screen 3: sliders to netem, the scenario check, and the background job."""

import json
import time

import pytest

from cipherlab.gui.experiments import JobBusy, Jobs, condition_name, netem_args


def test_round_trip_is_split_over_both_directions():
    assert netem_args(100) == "delay 50ms"
    assert netem_args(100, jitter_ms=20, loss_pct=1, rate_kbit=10000) == "delay 50ms 20ms loss 1% rate 10000kbit"
    assert netem_args(0, loss_pct=2.5) == "loss 2.5%"
    assert netem_args(0) == ""


@pytest.mark.parametrize("bad", [dict(rtt_ms=-1), dict(rtt_ms=0, loss_pct=101)])
def test_settings_out_of_range_are_refused(bad):
    with pytest.raises(ValueError):
        netem_args(**bad)


def test_condition_names():
    assert condition_name("congested-wifi", "delay 50ms 20ms loss 1% rate 10000kbit") == "congested-wifi"
    assert condition_name("congested-wifi", "delay 50ms") == "custom-delay-50ms"     # changed after choosing
    assert condition_name(None, "") == "baseline"
    assert condition_name(None, "delay 50ms 20ms loss 1%") == "custom-delay-50ms-20ms-loss-1%"


def test_scenario_takes_message_sizes_from_the_spec():
    from cipherlab.backends.registry import make_mlkem_backend
    from cipherlab.gui.experiments import scenario
    data = scenario(make_mlkem_backend("dsl"))
    assert data["missing"] == []
    assert [(m["name"], m["bytes"]) for m in data["messages"]] == [("ek", 1184), ("c", 1088), ("confirm", 32)]


class FakeReport:
    def write_json(self, path):
        path.write_text(json.dumps({"fake": True}))

    def to_text(self):
        return "fake"


def fake_local(backend, *, trials, warmup, timeout, progress):
    for n in range(warmup + trials):
        progress({"trial": n, "warmup": n < warmup, "status": "completed", "total": {"wall_ns": 2_000_000}})
    return FakeReport()


def test_local_run_reports_progress_and_saves(tmp_path):
    jobs = Jobs(tmp_path, run_local=fake_local)
    jobs.start(backend="dsl", where="local", conditions={}, trials=3, warmup=1, timeout=5)
    jobs.wait()
    status = jobs.status()
    assert status["state"] == "done" and status["done"] == 4
    assert status["saved"] == [f"experiment-dsl-{status['id']}/report"]
    assert (tmp_path / f"experiment-dsl-{status['id']}" / "report.json").exists()


def test_docker_run_follows_the_conditions(tmp_path):
    seen = {}

    def fake_docker(backend, conditions, *, trials, warmup, timeout, out, echo):
        seen.update(conditions=conditions, out=out)
        for name in conditions:
            echo(f"condition {name}: netem x (each direction)")
            for n in range(trials):
                echo(f"  trial {n}    completed       20.0 ms")
        return {}, out

    jobs = Jobs(tmp_path, run_docker=fake_docker)
    jobs.start(backend="openssl", where="docker", conditions={"baseline": "", "lossy": "loss 10%"},
               trials=2, warmup=0, timeout=5)
    jobs.wait()
    status = jobs.status()
    assert status["state"] == "done" and status["condition"] == "lossy" and status["done"] == 2
    assert status["saved"] == [f"netem-openssl-{status['id']}/baseline", f"netem-openssl-{status['id']}/lossy"]


def test_one_run_at_a_time_and_failures_are_reported(tmp_path):
    def slow_failure(backend, *, trials, warmup, timeout, progress):
        time.sleep(0.3)
        raise RuntimeError("server did not start")

    jobs = Jobs(tmp_path, run_local=slow_failure)
    jobs.start(backend="dsl", where="local", conditions={}, trials=1, warmup=0, timeout=5)
    with pytest.raises(JobBusy):
        jobs.start(backend="dsl", where="local", conditions={}, trials=1, warmup=0, timeout=5)
    jobs.wait()
    assert jobs.status()["state"] == "failed"
    assert "server did not start" in jobs.status()["error"]
