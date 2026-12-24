"""The client-server experiment under network conditions, in Docker with tc netem (step 5).

For each condition:

1. a server container and a client container start on their own Docker network;
2. inside each, ``tc qdisc add dev eth0 root netem ...`` adds the condition to the
   traffic it *sends*, so every direction gets the delay, loss or rate limit once
   (one-way delay d means a round trip of 2d);
3. the client runs the normal experiment (``cipherlab simulate --connect``) and
   stops the server at the end; the server's log is merged into the client's records.

Both containers come from one image whose base is pinned by digest
(docker/simulation.Dockerfile), and every report records the image id, the netem
settings actually installed (``tc qdisc show``) and the software versions.
"""

from __future__ import annotations

import json
import shlex
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from cipherlab.algorithms import DEFAULT_ALGORITHM, get_algorithm
from cipherlab.simulation.experiment import KEM_OPERATIONS, ExperimentReport, add_server_log

__all__ = ["CONDITIONS", "rebuild", "run_netem", "netem_table"]

ROOT = Path(__file__).resolve().parents[3]
IMAGE = "cipherlab-sim:local"
NETWORK = "cipherlab-net"
SERVER = "cipherlab-server"
PORT = 5000

# name -> netem arguments, applied to each direction. "" = no added impairment.
CONDITIONS = {
    "baseline": "",
    "delay-20ms": "delay 20ms",
    "delay-100ms": "delay 100ms",
    "jitter-50ms": "delay 50ms 20ms",          # 50 ms on average, varying by about 20 ms
    "loss-2%": "loss 2%",
    "loss-10%": "loss 10%",
    "rate-256kbit": "rate 256kbit",
}


def _docker(*args: str, check: bool = True, capture: bool = True) -> subprocess.CompletedProcess:
    proc = subprocess.run(["docker", *args], capture_output=capture, text=True)
    if check and proc.returncode != 0:
        raise RuntimeError(f"docker {args[0]} failed: {(proc.stderr or '').strip()[-500:]}")
    return proc


def build_image() -> str:
    """Build the image (cached after the first time) and return its id."""
    _docker("build", "-q", "-f", str(ROOT / "docker" / "simulation.Dockerfile"), "-t", IMAGE, str(ROOT))
    return _docker("image", "inspect", IMAGE, "--format", "{{.Id}}").stdout.strip()


def _shell(netem: str, qdisc_file: str, command: list[str]) -> str:
    """Install the netem condition, record what is installed, then run the command."""
    steps = []
    if netem:
        steps.append(f"tc qdisc add dev eth0 root netem {netem}")
    steps.append(f"tc qdisc show dev eth0 > {qdisc_file}")
    steps.append("exec " + shlex.join(command))
    return " && ".join(steps)


def run_condition(name: str, netem: str, out: Path, *, backend: str, trials: int, warmup: int,
                  seed: int | None, timeout: float, algorithm: str = DEFAULT_ALGORITHM,
                  echo: Callable[[str], None] | None = None) -> ExperimentReport:
    """One condition: server and client containers, the experiment, merged records."""
    _docker("rm", "-f", SERVER, check=False)
    volume = f"{out.resolve()}:/out"
    common = ["--network", NETWORK, "--cap-add", "NET_ADMIN", "-v", volume]
    server_cmd = ["cipherlab", "serve", "--algorithm", algorithm, "--backend", backend,
                  "--host", "0.0.0.0", "--port", str(PORT),
                  "--log", f"/out/{name}.server.jsonl", "--timeout", str(timeout)]
    client_cmd = ["cipherlab", "simulate", "--algorithm", algorithm, "--backend", backend,
                  "--connect", f"{SERVER}:{PORT}",
                  "--stop-server", "--trials", str(trials), "--warmup", str(warmup),
                  "--timeout", str(timeout), "--json", f"/out/{name}.client.json"]
    if seed is not None:
        server_cmd += ["--seed", str(seed)]
        client_cmd += ["--seed", str(seed)]
    if echo:
        client_cmd.append("-v")

    _docker("run", "-d", "--name", SERVER, *common, IMAGE, "sh", "-c",
            _shell(netem, f"/out/{name}.server.qdisc", server_cmd))
    _wait_ready()
    try:
        client = subprocess.Popen(
            ["docker", "run", "--rm", *common, IMAGE, "sh", "-c",
             _shell(netem, f"/out/{name}.client.qdisc", client_cmd)],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        for line in client.stdout:
            if echo and line.startswith(("  trial ", "  warm-up ")):
                echo(line.rstrip())
        client.wait()
        _wait_stopped()      # the client sent QUIT; if it could not, the container is removed below
    finally:
        _docker("rm", "-f", SERVER, check=False)

    client_json = out / f"{name}.client.json"
    if not client_json.exists():
        raise RuntimeError(f"{name}: the client wrote no results (exit code {client.returncode})")
    report = ExperimentReport.from_dict(json.loads(client_json.read_text(encoding="utf-8")))
    server_log = out / f"{name}.server.jsonl"
    if server_log.exists():
        add_server_log(report, [json.loads(l) for l in server_log.read_text(encoding="utf-8").splitlines() if l])
    report.setup["condition"] = {
        "name": name, "netem_each_direction": netem or "none",
        "client_qdisc": _read(out / f"{name}.client.qdisc"), "server_qdisc": _read(out / f"{name}.server.qdisc"),
    }
    report.write_json(out / f"{name}.json")
    (out / f"{name}.txt").write_text(report.to_text(), encoding="utf-8")
    return report


def _wait_ready(limit: float = 60.0) -> None:
    deadline = time.monotonic() + limit
    while time.monotonic() < deadline:
        logs = _docker("logs", SERVER, check=False)
        if "READY" in logs.stdout:
            return
        state = _docker("inspect", SERVER, "--format", "{{.State.Running}}", check=False).stdout.strip()
        if state == "false":
            raise RuntimeError(f"server container stopped: {(logs.stdout + logs.stderr).strip()[-500:]}")
        time.sleep(0.5)
    raise RuntimeError("server container did not become ready")


def _wait_stopped(limit: float = 30.0) -> None:
    deadline = time.monotonic() + limit
    while time.monotonic() < deadline:
        if _docker("inspect", SERVER, "--format", "{{.State.Running}}", check=False).stdout.strip() != "true":
            return
        time.sleep(0.5)


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8").strip() if path.exists() else ""


def run_netem(backend: str = "dsl", conditions: dict[str, str] | None = None, *,
              algorithm: str = DEFAULT_ALGORITHM, trials: int = 30, warmup: int = 1, seed: int | None = None,
              timeout: float = 60.0, out: Path | None = None,
              echo: Callable[[str], None] | None = None) -> tuple[dict, Path]:
    """Run every condition; returns the combined summary and the folder with all files."""
    entry = get_algorithm(algorithm)          # fail here, not inside a container
    scenario = entry.require_scenario()
    entry.check_backend(backend)
    conditions = conditions or CONDITIONS
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    out = out or ROOT / "benchmark_results" / f"netem-{entry.name.lower()}-{backend}-{stamp}"
    out.mkdir(parents=True, exist_ok=True)
    image_id = build_image()
    versions = _docker("run", "--rm", IMAGE, "sh", "-c",
                       "python --version; openssl version; tc -V; uname -r").stdout.strip().splitlines()
    _docker("network", "rm", NETWORK, check=False)
    _docker("network", "create", NETWORK)
    combined = {"algorithm": entry.name, "operations": [list(pair) for pair in scenario.operations],
                "backend": backend, "image": IMAGE, "image_id": image_id,
                "base_image": "python@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14",
                "versions": versions, "trials": trials, "warmup": warmup,
                "started": datetime.now(timezone.utc).isoformat(timespec="seconds"), "conditions": {}}
    try:
        for name, netem in conditions.items():
            if echo:
                echo(f"condition {name}: netem {netem or 'none'} (each direction)")
            report = run_condition(name, netem, out, backend=backend, trials=trials, warmup=warmup,
                                   seed=seed, timeout=timeout, algorithm=entry.name, echo=echo)
            combined["conditions"][name] = {"netem": netem or "none", "summary": report.summary}
            combined.setdefault("implementation", report.setup.get("client", {}))
            (out / "combined.json").write_text(json.dumps(combined, indent=2), encoding="utf-8")
    finally:
        _docker("rm", "-f", SERVER, check=False)
        _docker("network", "rm", NETWORK, check=False)
    (out / "combined.txt").write_text(netem_table(combined), encoding="utf-8")
    return combined, out


def rebuild(out: Path) -> dict:
    """Recompute every condition's summary from its saved trials and rewrite the combined files."""
    combined = json.loads((out / "combined.json").read_text(encoding="utf-8"))
    for name, cond in combined["conditions"].items():
        report = ExperimentReport.from_dict(json.loads((out / f"{name}.json").read_text(encoding="utf-8")))
        report.resummarise()
        report.write_json(out / f"{name}.json")
        (out / f"{name}.txt").write_text(report.to_text(), encoding="utf-8")
        cond["summary"] = report.summary
    (out / "combined.json").write_text(json.dumps(combined, indent=2), encoding="utf-8")
    (out / "combined.txt").write_text(netem_table(combined), encoding="utf-8")
    return combined


def _implementation(combined: dict) -> str:
    info = combined.get("implementation") or {}
    if not info:
        return "not recorded (run made before 22.12)"
    return f"{info.get('name')} {info.get('version')} ({info.get('engine')})"


def netem_table(combined: dict) -> str:
    """One line per condition: outcome, exchange time, and how much of it was not computing."""
    algorithm = combined.get("algorithm", "ML-KEM-768")        # runs saved before 24.12 were all ML-KEM-768
    ops = [op for op, _ in combined.get("operations", KEM_OPERATIONS)]
    lines = [
        f"Client-server experiment under network conditions: {algorithm}, backend {combined['backend']}",
        f"  implementation : {_implementation(combined)}",
        f"  image          : {combined['image_id'][:19]} from {combined['base_image'][:26]}...",
        f"  software       : {', '.join(combined['versions'])}",
        f"  trials         : {combined['trials']} per condition (+{combined['warmup']} warm-up)",
        "  netem settings apply to each direction: one-way delay d means a round trip of 2d.",
        "",
        f"  {'condition':<14}{'netem':<18}{'done/fail/t.o.':>15}{'median ms':>11}{'p95 ms':>10}"
        f"{'compute ms':>12}{'other ms':>10}{'p95':>10}",
    ]
    for name, c in combined["conditions"].items():
        s = c["summary"]
        st = s["status"]
        t = s["times_ms"]
        total = t.get("total wall", {})
        compute = sum(t[f"{op} wall"]["median"] for op in ops if f"{op} wall" in t)
        other = t.get("other wall", {})
        nan = float("nan")
        lines.append(
            f"  {name:<14}{c['netem']:<18}{st['completed']:>6}/{st['failed']}/{st['timed out']:<6}"
            f"{total.get('median', nan):>11.0f}{total.get('p95', nan):>10.0f}{compute:>12.0f}"
            f"{other.get('median', nan):>10.0f}{other.get('p95', nan):>10.0f}")
    lines += ["",
              f"  compute = median {' + '.join(ops)}.",
              "  other = per trial, the exchange minus its operations (network delay, resending after",
              "  loss, transfer time, connection set-up); median and p95 over the trials."]
    return "\n".join(lines)
