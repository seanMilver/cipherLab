"""Step-5 helpers that need no Docker: the shell command and the combined table."""

from cipherlab.cli.main import main
from cipherlab.simulation.experiment import ExperimentReport, add_server_log
from cipherlab.simulation.netem import CONDITIONS, _shell, netem_table


def test_shell_installs_netem_then_records_it_then_runs():
    cmd = _shell("delay 20ms", "/out/x.qdisc", ["cipherlab", "serve", "--log", "/out/a b.jsonl"])
    assert cmd == ("tc qdisc add dev eth0 root netem delay 20ms && tc qdisc show dev eth0 > /out/x.qdisc"
                   " && exec cipherlab serve --log '/out/a b.jsonl'")
    assert not _shell("", "/out/x.qdisc", ["true"]).startswith("tc qdisc add")


def test_table_splits_compute_from_the_rest():
    def summary(total, each):
        return {"status": {"completed": 5, "failed": 0, "timed out": 0}, "success_rate": 1.0, "times_ms": {
            "total wall": {"median": total, "p95": total + 5},
            "other wall": {"median": total - 3 * each, "p95": total - 3 * each + 1},
            **{f"{k} wall": {"median": each} for k in ("keygen", "encaps", "decaps")}}}
    combined = {"backend": "openssl", "image_id": "sha256:" + "a" * 64, "base_image": "python@sha256:" + "b" * 64,
                "versions": ["Python 3.12"], "trials": 5, "warmup": 1, "conditions": {
                    "baseline": {"netem": "none", "summary": summary(30, 9)},
                    "delay-20ms": {"netem": "delay 20ms", "summary": summary(147, 9)}}}
    rows = [line.split() for line in netem_table(combined).splitlines() if line.startswith(("  baseline", "  delay-"))]
    assert rows[0] == ["baseline", "none", "5/0/0", "30", "35", "27", "3", "4"]
    assert rows[1] == ["delay-20ms", "delay", "20ms", "5/0/0", "147", "152", "27", "120", "121"]


def test_server_log_is_folded_into_a_loaded_report():
    report = ExperimentReport.from_dict({"setup": {"warmup": 0, "server": {}}, "trials": [
        {"trial": 0, "status": "completed", "total": {"wall_ns": 1}, "bytes_sent": 1, "bytes_received": 1}]})
    add_server_log(report, [{"server": {"name": "openssl"}},
                            {"trial": 0, "status": "completed", "encaps": {"wall_ns": 2_000_000}}])
    assert report.setup["server"] == {"name": "openssl"}
    assert report.summary["times_ms"]["encaps wall"]["median"] == 2.0


def test_unknown_condition_is_refused(capsys):
    try:
        main(["netem", "--conditions", "nope"])
    except SystemExit as exc:
        assert exc.code == 2
    assert "unknown condition 'nope'" in capsys.readouterr().err
    assert "baseline" in CONDITIONS and CONDITIONS["baseline"] == ""


def test_demo_only_shows_a_saved_run_from_the_same_engine(tmp_path, monkeypatch):
    import json
    from cipherlab import demo

    def save(name, engine):
        folder = tmp_path / "benchmark_results" / name
        folder.mkdir(parents=True)
        data = {"conditions": {}} if engine is None else {"conditions": {}, "implementation": {"engine": engine}}
        (folder / "combined.json").write_text(json.dumps(data))
        (folder / "combined.txt").write_text(name)

    save("netem-dsl-20261221-091221", "cipherlab-interpreter 0.1.0")
    save("netem-dsl-20261222-100000", "cipherlab-python 0.1.0")
    save("netem-dsl-20261223-100000", None)          # before engines were recorded
    monkeypatch.setattr(demo, "ROOT", tmp_path)
    assert demo._saved_network_run("dsl", "cipherlab-python 0.1.0").name == "netem-dsl-20261222-100000"
    save("netem-ml-kem-768-dsl-20261224-100000", "cipherlab-python 0.1.0")    # named since 24.12
    assert demo._saved_network_run("dsl", "cipherlab-python 0.1.0").name == "netem-ml-kem-768-dsl-20261224-100000"
    assert demo._saved_network_run("dsl", "cipherlab-python 0.1.0", "Other-KEM") is None
    assert demo._saved_network_run("dsl", "cipherlab-interpreter 0.1.0").name == "netem-dsl-20261221-091221"
    assert demo._saved_network_run("dsl", "something else") is None
