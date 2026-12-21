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
