"""The joint demo: from the compiled spec, through reference tests, to a client-server run and report.

    cipherlab demo                 quick version for a live demo (about half a minute)
    cipherlab demo --full          every NIST case and 30 exchanges (a few minutes)
    cipherlab demo --network       also run three network conditions live in Docker
    cipherlab demo --pause         wait for Enter between steps, to talk through each one
    cipherlab demo --algorithm X   another registered algorithm (default ML-KEM-768)

Everything the demo produces is saved in one folder (default
benchmark_results/demo-<time>/), with a summary.md that lists each step's result.
"""

from __future__ import annotations

import hashlib
import platform
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from cipherlab import __version__

__all__ = ["run_demo"]

ROOT = Path(__file__).resolve().parents[2]
QUICK = {"limit": 2, "trials": 5, "net_trials": 3}
FULL = {"limit": None, "trials": 30, "net_trials": 30}
LIVE_CONDITIONS = {"baseline": "", "delay-100ms": "delay 100ms", "loss-10%": "loss 10%"}


def _git_commit() -> str:
    try:
        sha = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"],
                             capture_output=True, text=True, timeout=10).stdout.strip()
        dirty = subprocess.run(["git", "-C", str(ROOT), "status", "--porcelain", "--untracked-files=no"],
                               capture_output=True, text=True, timeout=10).stdout.strip()
        return f"{sha}{' (with uncommitted changes)' if dirty else ''}" if sha else "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def _saved_network_run(backend: str, engine: str, algorithm: str = "ML-KEM-768") -> Path | None:
    """The latest saved `cipherlab netem` run of this algorithm measured with this exact engine.

    Runs from before the engine was recorded, or with another engine (e.g. the old
    interpreter), are skipped so the demo never shows numbers from a different engine.
    Folders are named netem-<algorithm>-<backend>-<time>; runs saved before 24.12 are
    netem-<backend>-<time> and were all ML-KEM-768.
    """
    import json
    results = ROOT / "benchmark_results"
    folders = {*results.glob(f"netem-{algorithm.lower()}-{backend}-*"), *results.glob(f"netem-{backend}-*")}
    for folder in sorted(folders, key=lambda f: f.name[-15:], reverse=True):     # newest first, by time stamp
        try:
            data = json.loads((folder / "combined.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if (data.get("algorithm", "ML-KEM-768") == algorithm and (folder / "combined.txt").exists()
                and data.get("implementation", {}).get("engine") == engine):
            return folder
    return None


def _shown(path: Path) -> str:
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return str(path)


def run_demo(backend: str = "dsl", *, algorithm: str = "ML-KEM-768", full: bool = False, network: bool = False,
             out: Path | None = None, pause: bool = False,
             say: Callable[[str], None] = print) -> tuple[bool, Path]:
    """Run the demo; returns (everything passed, folder with the reports)."""
    from cipherlab.algorithms import get_algorithm
    from cipherlab.compiler.compiler import compile_source
    from cipherlab.conformance import run_suite
    from cipherlab.simulation.experiment import run_experiment

    entry = get_algorithm(algorithm)
    scenario = entry.require_scenario()          # check everything before the first step
    entry.check_backend(backend)
    suite = entry.load_vectors()
    size = FULL if full else QUICK
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    out = out or ROOT / "benchmark_results" / f"demo-{entry.name.lower()}-{backend}-{stamp}"
    out.mkdir(parents=True, exist_ok=True)
    summary = [f"# cipherLab demo, {datetime.now(timezone.utc).isoformat(timespec='seconds')}", "",
               f"- algorithm: **{entry.name}**, implementation tested: **{backend}**,"
               f" mode: **{'full' if full else 'quick'}**",
               f"- cipherLab {__version__}, git commit {_git_commit()}, Python {platform.python_version()},"
               f" {platform.platform(terse=True)}", ""]
    ok = True
    step_no = 0

    def step(title: str, why: str) -> None:
        nonlocal step_no
        step_no += 1
        if pause and step_no > 1:
            input("\n  [Enter] for the next step ")
        say(f"\n{'=' * 78}\n STEP {step_no}. {title}\n {why}\n{'=' * 78}")

    # 1. the specification ----------------------------------------------------------------
    step(f"The specification: {entry.name} written in the cipherLab language",
         "The .cdsl file is parsed and type-checked; each `algorithm` block becomes runnable.")
    text = entry.source.read_text(encoding="utf-8")
    start = time.perf_counter()
    module = compile_source(text)
    compile_ms = (time.perf_counter() - start) * 1000
    sha = hashlib.sha256(text.encode()).hexdigest()[:12]
    say(f"  file     : {_shown(entry.source)} ({len(text.splitlines())} lines,"
        f" sha256 {sha})")
    say(f"  compiled : in {compile_ms:.0f} ms, {len(module.algorithms)} algorithm blocks")
    say("  (type [n][8] = n bytes; [8] = one byte)")
    for alg in module.algorithms.values():
        ins = ", ".join(f"{n}: {t}" for n, t in alg.input_types.items())
        outs = ", ".join(f"{n}: {t}" for n, t in alg.outputs)
        say(f"    {alg.name:<15}({ins}) -> {outs}")
    summary += ["## 1. Specification",
                f"- `{entry.source.name}` (sha256 {sha}) compiled in {compile_ms:.0f} ms;"
                f" blocks: {', '.join(module.algorithms)}", ""]

    # 2. the interface ------------------------------------------------------------------------
    step("One interface for every implementation",
         "Tests and experiments only talk to this interface, so they run unchanged on any backend.")
    impl = entry.backend(backend)
    info = impl.info.as_dict()
    for key, value in info.items():
        if key not in impl.spec.operations:
            say(f"  {key:<9}: {value}")

    def fields(fs):
        return ", ".join(f"{f.name}[{f.length}]{'*' if f.secret else ''}" for f in fs)
    for name, op in impl.spec.operations.items():
        block = f"  (block {info[name]})" if name in info else ""
        say(f"  {name:<9}: ({fields(op.inputs)}) -> ({fields(op.outputs)}){block}")
    say("  (* = secret: never written to any report)")
    summary += ["## 2. Interface", f"- {impl.info.name} {impl.info.version} ({impl.info.engine})", ""]

    # 3. reference tests ------------------------------------------------------------------------
    limit = size["limit"]
    step(f"Reference tests: {suite.version}",
         f"{suite.source}. Every output is compared byte for byte with the expected answer."
         + ("" if limit is None else f" Quick mode: {limit} cases per group."))
    report = run_suite(impl, suite, limit=limit)
    say(report.to_text())
    report.write_json(out / "1-match-report.json")
    (out / "1-match-report.txt").write_text(report.to_text(), encoding="utf-8")
    c = report.counts
    ok &= report.ok
    summary += ["## 3. Reference tests (NIST ACVP, " + report.reference["version"] + ")",
                f"- {c['match']} match, {c['behaviour passed']} behaviour passed, {c['failed']} failed,"
                f" {c['not tested']} not tested", ""]

    # 4. client-server --------------------------------------------------------------------------
    trials = size["trials"]
    step("Client and server run the exchange over TCP",
         f"{scenario.flow}. {trials} measured trials + 1 warm-up.")
    exp = run_experiment(backend, algorithm=entry.name, trials=trials, warmup=1,
                         progress=lambda r: say(f"  {'warm-up' if r['warmup'] else 'trial'} {r['trial']:<3}"
                                                f" {r['status']:<10} {r['total']['wall_ns'] / 1e6:8.0f} ms"))
    say(exp.to_text())
    exp.write_json(out / "2-client-server.json")
    (out / "2-client-server.txt").write_text(exp.to_text(), encoding="utf-8")
    s = exp.summary
    total = s["times_ms"].get("total wall", {})
    ok &= s["success_rate"] == 1.0
    summary += ["## 4. Client-server over TCP",
                f"- {s['status']['completed']}/{s['trials']} completed; exchange median"
                f" {total.get('median', 0):.0f} ms, p95 {total.get('p95', 0):.0f} ms;"
                f" {s['bytes'].get('client -> server')} B client->server,"
                f" {s['bytes'].get('server -> client')} B server->client", ""]

    # 5. network conditions -------------------------------------------------------------------
    if network:
        from cipherlab.simulation.netem import netem_table, run_netem
        n = size["net_trials"]
        step("The same exchange under network conditions (Docker + tc netem)",
             f"Server and client in two containers; {', '.join(LIVE_CONDITIONS)}; {n} trials each.")
        combined, net_dir = run_netem(backend, LIVE_CONDITIONS, algorithm=entry.name, trials=n, warmup=1,
                                      out=out / "3-network",
                                      echo=lambda line: say(line))
        table = netem_table(combined)
        ok &= all(c["summary"]["success_rate"] == 1.0 for c in combined["conditions"].values())
        source = "run live"
    else:
        step("The same exchange under network conditions (Docker + tc netem)",
             "Not run live (add --network); showing the latest saved full run instead.")
        saved = _saved_network_run(backend, impl.info.engine, entry.name)
        table = (saved / "combined.txt").read_text(encoding="utf-8") if saved else (
            f"  no saved run with {impl.info.engine} yet:"
            f" cipherlab netem --algorithm {entry.name} --backend {backend}")
        source = f"saved run {saved.name}" if saved else "none"
    say(table)
    (out / "3-network.txt").write_text(table, encoding="utf-8")
    summary += [f"## 5. Network conditions ({source})", "```", table, "```", ""]

    summary.append(f"**Result: {'everything passed' if ok else 'SOMETHING FAILED, see the reports'}**")
    (out / "summary.md").write_text("\n".join(summary) + "\n", encoding="utf-8")
    say(f"\n{'=' * 78}\n DEMO {'PASSED' if ok else 'FAILED'}. Reports and summary.md in:\n {out}\n{'=' * 78}")
    return ok, out
