"""Screen 4 reads saved results: listing, traceability and the command that reproduces a run."""

import json

import pytest

from cipherlab.gui.results import ResultNotFound, list_experiments, load_experiment

DSL = {"name": "cipherlab-dsl", "version": "build-abc", "engine": "cipherlab-python 0.1.0", "source": "x.cdsl"}


def experiment(started, condition=None, client=DSL, median=20.0):
    stats = {"median": median, "p95": median * 1.2, "min": median, "max": median * 2, "n": 30}
    setup = {"client": client, "server": client, "started": started, "warmup": 1}
    if condition:
        setup["condition"] = condition
    return {"setup": setup,
            "summary": {"trials": 30, "success_rate": 1.0, "status": {"completed": 30},
                        "times_ms": {"total wall": stats}, "bytes": {}},
            "trials": [{"trial": 0}]}


def write(folder, name, data):
    folder.mkdir(parents=True, exist_ok=True)
    (folder / name).write_text(json.dumps(data))


@pytest.fixture
def results(tmp_path):
    root = tmp_path / "benchmark_results"
    net = root / "netem-dsl-20261222-100000"
    write(net, "baseline.json", experiment("2026-12-22T10:00:00", {"name": "baseline", "netem_each_direction": "none"}))
    write(net, "loss-3%.json", experiment("2026-12-22T10:01:00", {"name": "loss-3%", "netem_each_direction": "loss 3%"}))
    write(net, "baseline.client.json", experiment("2026-12-22T10:00:00"))          # raw copy: not listed
    write(net, "combined.json", {"image_id": "sha256:feed", "versions": ["Python 3.12"], "conditions": {}})
    write(root / "demo-dsl-20261221-090000", "2-client-server.json", experiment("2026-12-21T09:00:00"))
    write(root / "conformance-dsl-20261222-090000", "report.json",
          {"backend": DSL, "counts": {"match": 55, "failed": 0}, "started": "2026-12-22T09:00:00",
           "reference": {"version": "ACVP v1"}, "results": []})
    write(root / "conformance-dsl-20261220-090000", "report.json",
          {"backend": DSL, "counts": {"match": 50, "failed": 5}, "started": "2026-12-20T09:00:00", "results": []})
    return root


def test_lists_experiments_newest_first_without_raw_copies(results):
    ids = [e["id"] for e in list_experiments(results)]
    assert ids == ["netem-dsl-20261222-100000/loss-3%", "netem-dsl-20261222-100000/baseline",
                   "demo-dsl-20261221-090000/2-client-server"]


def test_report_links_the_latest_nist_run_of_the_same_build(results):
    data = load_experiment(results, "netem-dsl-20261222-100000/baseline")
    assert data["conformance"]["counts"] == {"match": 55, "failed": 0}
    assert data["docker"]["image_id"] == "sha256:feed"


def test_no_nist_run_for_another_engine(results):
    other = {**DSL, "engine": "cipherlab-interpreter 0.1.0"}
    write(results / "demo-interpreter-20261223-090000", "2-client-server.json", experiment("2026-12-23T09:00:00", client=other))
    data = load_experiment(results, "demo-interpreter-20261223-090000/2-client-server")
    assert data["conformance"] is None and data["backend"] == "interpreter"


def test_reproduce_commands(results):
    assert load_experiment(results, "netem-dsl-20261222-100000/baseline")["reproduce"] == \
        'cipherlab netem --backend dsl --conditions "baseline" --trials 30 --warmup 1'
    assert load_experiment(results, "netem-dsl-20261222-100000/loss-3%")["reproduce"] == \
        'cipherlab netem --backend dsl --conditions "loss-3%=loss 3%" --trials 30 --warmup 1'
    local = load_experiment(results, "demo-dsl-20261221-090000/2-client-server")
    assert local["reproduce"] == "cipherlab simulate --backend dsl --trials 30 --warmup 1"
    assert local["condition"] == "local (no netem)" and local["docker"] is None


@pytest.mark.parametrize("bad", ["../outside", "netem-dsl-20261222-100000/missing", "conformance-dsl-20261222-090000/report"])
def test_only_experiment_files_inside_the_results_folder(results, bad):
    (results.parent / "outside.json").write_text(json.dumps(experiment("x")))
    with pytest.raises(ResultNotFound):
        load_experiment(results, bad)


def timed(trial, keygen, encaps, decaps, total, warmup=False, status="completed"):
    part = lambda ms: {"wall_ns": int(ms * 1e6), "cpu_ns": int(ms * 1e6)}
    return {"trial": trial, "status": status, "warmup": warmup, "keygen": part(keygen), "encaps": part(encaps),
            "decaps": part(decaps), "total": {"wall_ns": int(total * 1e6)}}


def test_trial_rows_leave_out_the_warm_up_and_give_the_network_part(results):
    data = experiment("2026-12-23T09:00:00")
    data["trials"] = [timed(0, 50, 50, 50, 900, warmup=True), timed(1, 5, 6, 7, 40), timed(2, 5, 6, 7, 60)]
    write(results / "demo-dsl-20261223-090000", "2-client-server.json", data)
    rows = load_experiment(results, "demo-dsl-20261223-090000/2-client-server")["trial_rows"]
    assert [r["trial"] for r in rows] == [1, 2]
    assert rows[0]["keygen"] == 5 and rows[0]["total"] == 40
    assert rows[0]["network"] == pytest.approx(22) and rows[1]["network"] == pytest.approx(42)


def test_overview_medians_and_older_reports_without_the_network_part(results):
    data = experiment("2026-12-23T09:00:00")
    stats = lambda m: {"median": m, "p95": m, "min": m, "max": m, "n": 3}
    data["summary"]["times_ms"].update({"keygen wall": stats(5), "encaps wall": stats(6), "decaps wall": stats(7)})
    # Saved before "other wall" existed: worked out from the trials (nearest-rank median).
    data["trials"] = [timed(1, 5, 6, 7, 40), timed(2, 5, 6, 7, 60), timed(3, 5, 6, 7, 30), timed(4, 5, 6, 7, 99, status="failed")]
    write(results / "demo-dsl-20261223-090000", "2-client-server.json", data)
    entry = next(e for e in list_experiments(results) if e["folder"] == "demo-dsl-20261223-090000")
    assert entry["medians_ms"]["computing"] == pytest.approx(18)
    assert entry["medians_ms"]["network"] == pytest.approx(22)      # of 12, 22, 42; the failed one left out
    assert entry["medians_ms"]["total_p95"] == pytest.approx(24)
    assert entry["netem"] == "none" and entry["docker"] is False
