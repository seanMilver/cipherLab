"""A client-server experiment: many trials, measured, summarised.

By default the experiment starts the server as a separate process on this
machine; with ``connect`` it uses a server that is already running elsewhere
(netem.py puts client and server in containers with network conditions).

The algorithm's entry (``--algorithm``) supplies the backend and the scenario, i.e.
what one trial is. The report records the scenario's operations, so a saved report
can be summarised again later without knowing the algorithm.

The first ``warmup`` trials are run but left out of the statistics: the first
run of a program is often slower (files, caches), which says nothing about the
algorithm. Times are summarised by median and 95th percentile (review 3.1.7),
because a single slow outlier would distort an average.
"""

from __future__ import annotations

import json
import math
import platform
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from cipherlab.algorithms import DEFAULT_ALGORITHM, get_algorithm
from cipherlab.simulation.client import run_trial, send_quit
from cipherlab.simulation.measure import Randomness

__all__ = ["ExperimentReport", "add_server_log", "cpu_clock_step_ms", "percentile", "run_experiment", "summarise"]

STATUSES = ("completed", "failed", "timed out")

KEM_OPERATIONS = (("keygen", "client"), ("encaps", "server"), ("decaps", "client"))
"""The operations of reports saved before they were recorded; all of those were ML-KEM."""


def operations_of(setup: dict) -> tuple[tuple[str, str], ...]:
    """(operation, side) pairs of the scenario a report was made with."""
    return tuple(tuple(pair) for pair in setup.get("operations", KEM_OPERATIONS))


def cpu_clock_step_ms(samples: int = 3) -> float:
    """The real step of the CPU clock, found by watching it tick (Windows: about 15.6 ms).

    The operating system's advertised resolution can be much finer than the clock
    actually moves, so it is measured: values below this step are not meaningful.
    """
    steps = []
    for _ in range(samples):
        start = time.process_time_ns()
        while (now := time.process_time_ns()) == start:
            pass
        steps.append(now - start)
    return min(steps) / 1e6


def percentile(values: list[float], p: float) -> float:
    """Nearest-rank percentile: the smallest value with at least p% of values at or below it."""
    ordered = sorted(values)
    return ordered[max(0, math.ceil(p / 100 * len(ordered)) - 1)]


def summarise(trials: list[dict], warmup: int = 0,
              operations: tuple[tuple[str, str], ...] = KEM_OPERATIONS) -> dict:
    measured = [t for t in trials if t["trial"] >= warmup]
    done = [t for t in measured if t["status"] == "completed"]
    summary: dict = {
        "trials": len(measured),
        "warmup_left_out": len(trials) - len(measured),
        "status": {s: sum(t["status"] == s for t in measured) for s in STATUSES},
        "success_rate": len(done) / len(measured) if measured else 0.0,
        "times_ms": {},
        "bytes": {},
    }
    ops = [op for op, _ in operations]
    for key in (*ops, "total"):
        for metric in ("wall_ns", "cpu_ns", "peak_bytes"):
            values = [t[key][metric] for t in done if metric in t.get(key, {})]
            if not values:
                continue
            if metric == "peak_bytes":
                summary.setdefault("peak_memory_kib", {})[key] = {
                    "median": percentile(values, 50) / 1024, "max": max(values) / 1024}
            else:
                summary["times_ms"][f"{key} {metric[:-3]}"] = {
                    "median": percentile(values, 50) / 1e6, "p95": percentile(values, 95) / 1e6,
                    "min": min(values) / 1e6, "max": max(values) / 1e6, "n": len(values)}
    # Per trial: the part of the exchange that was not computing (network, waiting, set-up).
    # Taken per trial and then the median -- not "median total minus median of each step",
    # which is wrong when computing time varies from trial to trial.
    other = [t["total"]["wall_ns"] - sum(t[k]["wall_ns"] for k in ops)
             for t in done if all("wall_ns" in t.get(k, {}) for k in ops)]
    if other:
        summary["times_ms"]["other wall"] = {
            "median": percentile(other, 50) / 1e6, "p95": percentile(other, 95) / 1e6,
            "min": min(other) / 1e6, "max": max(other) / 1e6, "n": len(other)}
    for direction, name in (("bytes_sent", "client -> server"), ("bytes_received", "server -> client")):
        values = [t[direction] for t in done]
        if values:
            summary["bytes"][name] = percentile(values, 50)
    return summary


@dataclass
class ExperimentReport:
    setup: dict
    trials: list[dict] = field(default_factory=list)
    summary: dict = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict) -> "ExperimentReport":
        return cls(data["setup"], data["trials"], data.get("summary", {}))

    def to_dict(self) -> dict:
        return {"setup": self.setup, "summary": self.summary, "trials": self.trials}

    def write_json(self, path: Path) -> None:
        Path(path).write_text(json.dumps(self.to_dict(), indent=2), encoding="utf-8")

    def resummarise(self) -> None:
        self.summary = summarise(self.trials, self.setup["warmup"], operations_of(self.setup))

    def to_text(self) -> str:
        s, su = self.setup, self.summary
        lines = [
            f"Client-server experiment: {s['algorithm']} over TCP",
            f"  client         : {_name(s['client'])}",
            f"  server         : {_name(s['server'])}",
            f"  address        : {s['address']} ({'server started here' if s['local_server'] else 'remote server'})",
            *([f"  scenario       : {s['scenario']} ({s['flow']})"] if s.get("scenario") else []),
            f"  trials         : {su['trials']} measured + {su['warmup_left_out']} warm-up, timeout {s['timeout_s']} s",
            f"  randomness     : {s['randomness']}",
            f"  run            : {s['started']}, Python {s['python']}, {s['platform']}",
            "",
            "  status         : " + ", ".join(f"{n} {k}" for k, n in su["status"].items())
            + f"  (success rate {su['success_rate']:.0%})",
            "",
            f"  {'time (ms)':<22}{'median':>10}{'p95':>10}{'min':>10}{'max':>10}",
        ]
        for name, t in su["times_ms"].items():
            lines.append(f"  {name:<22}{t['median']:>10.1f}{t['p95']:>10.1f}{t['min']:>10.1f}{t['max']:>10.1f}")
        if su.get("peak_memory_kib"):
            lines += ["", f"  {'peak memory (KiB)':<22}{'median':>10}{'max':>10}"]
            for name, m in su["peak_memory_kib"].items():
                lines.append(f"  {name:<22}{m['median']:>10.0f}{m['max']:>10.0f}")
        lines.append("")
        for name, n in su["bytes"].items():
            lines.append(f"  bytes {name:<16}{n:>10}  per exchange, including 5-byte message headers")
        problems = [t for t in self.trials if t["status"] != "completed"]
        if problems:
            lines.append("")
            for t in problems:
                lines.append(f"  trial {t['trial']:<4} {t['status']:<10} {t.get('error', '')}")
        if s.get("stop_server_error"):
            lines += ["", f"  warning: could not tell the server to stop ({s['stop_server_error']})"]
        lines += ["", "  wall = real time, including waiting; cpu = time spent computing in that process"
                  f" (its clock moves in steps of {s['cpu_clock_step_ms']:.1f} ms here).",
                  _where_measured(operations_of(s))]
        if s["memory"]:
            lines.append("  memory was tracked, which slows Python down: compare times only from runs without --memory.")
        if "openssl-cli" in (s["client"].get("engine"), s["server"].get("engine")):
            lines.append("  openssl-cli: each operation starts an openssl process; its work is in wall time,"
                         " not in this process's cpu time.")
        return "\n".join(lines)


def _where_measured(operations: tuple[tuple[str, str], ...]) -> str:
    """For ML-KEM: "encaps is measured on the server; keygen, decaps and the whole exchange on the client." """
    server = [op for op, side in operations if side == "server"]
    client = [op for op, side in operations if side != "server"]
    on_client = f"{', '.join(client)} and the whole exchange" if client else "the whole exchange"
    if not server:
        return f"  {on_client} are measured on the client."
    return f"  {' and '.join(server)} {'is' if len(server) == 1 else 'are'} measured on the server; {on_client} on the client."


def _name(info: dict) -> str:
    return f"{info.get('name')} {info.get('version')} ({info.get('engine')})" if info else "unknown"


def run_experiment(
    backend: str = "dsl",
    *,
    algorithm: str = DEFAULT_ALGORITHM,
    trials: int = 30,
    warmup: int = 1,
    seed: int | None = None,
    timeout: float = 60.0,
    memory: bool = False,
    source: Path | None = None,
    connect: tuple[str, int] | None = None,
    stop_server: bool = False,
    progress: Callable[[dict], None] | None = None,
) -> ExperimentReport:
    """Run ``warmup + trials`` trials of the algorithm's scenario and summarise them.

    With ``connect`` the server runs elsewhere; ``stop_server`` then sends it QUIT at
    the end, and its log can be added later with :func:`add_server_log`.
    """
    entry = get_algorithm(algorithm)
    scenario = entry.require_scenario()
    client = entry.backend(backend, source)
    randomness = Randomness(seed)
    server_log: list[dict] = []
    with tempfile.TemporaryDirectory(prefix="cipherlab-sim-") as tmp:
        proc = None
        if connect is None:
            log_path = Path(tmp) / "server.jsonl"
            proc, address = _start_server(entry.name, backend, source, log_path, seed, timeout, memory)
        else:
            address = connect
        try:
            setup = {
                "algorithm": client.spec.name, "scenario": scenario.name, "flow": scenario.flow,
                "operations": [list(pair) for pair in scenario.operations],
                "client": client.info.as_dict(), "server": {},
                "address": f"{address[0]}:{address[1]}", "local_server": proc is not None,
                "timeout_s": timeout, "warmup": warmup, "randomness": randomness.describe(),
                "memory": memory, "python": platform.python_version(),
                "cpu_clock_step_ms": cpu_clock_step_ms(),
                "platform": platform.platform(terse=True),
                "started": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            }
            records = []
            for n in range(warmup + trials):
                record = run_trial(client, address, n, scenario=scenario, randomness=randomness,
                                   timeout=timeout, memory=memory)
                record["warmup"] = n < warmup
                records.append(record)
                if progress:
                    progress(record)
        finally:
            if proc is None and stop_server:
                try:
                    send_quit(address, timeout)
                except OSError as exc:   # the server is gone: keep the trials already measured
                    setup["stop_server_error"] = f"{type(exc).__name__}: {exc}"
            if proc is not None:
                _stop_server(proc, address)
                server_log = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines() if line]
    report = ExperimentReport(setup, records)
    add_server_log(report, server_log)
    return report


def add_server_log(report: ExperimentReport, server_log: list[dict]) -> None:
    """Fold the server's records (one JSON object per line of its log) into the report."""
    if server_log and "server" in server_log[0]:
        report.setup["server"] = server_log[0]["server"]
        server_log = server_log[1:]
    _merge(report.trials, server_log, operations_of(report.setup))
    report.resummarise()


def _merge(records: list[dict], server_records: list[dict],
           operations: tuple[tuple[str, str], ...] = KEM_OPERATIONS) -> None:
    """Add the server's measurements (ML-KEM: encaps) to the client's record of the same trial."""
    by_trial = {r["trial"]: r for r in server_records if r.get("trial") is not None}
    for record in records:
        server = by_trial.get(record["trial"])
        if server is None:
            continue
        for op, side in operations:
            if side == "server" and op in server:
                record[op] = server[op]
        record["server_status"] = server["status"]
        if server["status"] != "completed" and record["status"] == "completed":
            record["status"] = server["status"]      # both sides must agree it worked
        if server.get("error") and "error" not in record:
            record["error"] = f"server: {server['error']}"


def _start_server(algorithm, backend, source, log_path, seed, timeout, memory):
    cmd = [sys.executable, "-m", "cipherlab.simulation.server", "--algorithm", algorithm, "--backend", backend,
           "--port", "0", "--log", str(log_path), "--timeout", str(timeout)]
    if source:
        cmd += ["--source", str(source)]
    if seed is not None:
        cmd += ["--seed", str(seed)]
    if memory:
        cmd.append("--memory")
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    line = proc.stdout.readline()            # blocks until READY (after the DSL compiled)
    if not line.startswith("READY "):
        proc.kill()
        raise RuntimeError(f"server did not start: {line.strip() or proc.stderr.read().strip()[-500:]}")
    _, host, port = line.split()
    return proc, (host, int(port))


def _stop_server(proc: subprocess.Popen, address: tuple[str, int]) -> None:
    try:
        send_quit(address)
        proc.wait(timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        proc.kill()
        proc.wait()
    finally:
        proc.stdout.close()
        proc.stderr.close()
