"""Screen 3 (Network experiment, FR-06, FR-07): turning the screen's settings into a run.

* :func:`netem_args` turns the sliders into tc netem arguments. netem works on the traffic a
  container *sends*, and both containers get the same arguments, so every setting applies to
  each direction: a round trip of 100 ms is 50 ms each way.
* :func:`scenario` checks that an implementation has every operation the key exchange needs,
  and takes the message sizes from its spec.
* :class:`Jobs` runs one experiment at a time in a background thread, so the screen can show
  progress while it runs. It calls the same run_netem / run_experiment as the CLI.
"""

from __future__ import annotations

import re
import threading
import time
import traceback
from datetime import datetime
from pathlib import Path
from typing import Callable

__all__ = ["PROFILES", "Jobs", "JobBusy", "condition_name", "netem_args", "scenario"]

# Example settings, to start from; they are not measurements of real networks.
PROFILES = {
    "baseline": {"label": "No impairment (baseline)", "rtt_ms": 0, "jitter_ms": 0, "loss_pct": 0, "rate_kbit": 0},
    "broadband": {"label": "Good broadband", "rtt_ms": 20, "jitter_ms": 2, "loss_pct": 0, "rate_kbit": 0},
    "mobile-4g": {"label": "4G mobile", "rtt_ms": 60, "jitter_ms": 10, "loss_pct": 0.5, "rate_kbit": 20000},
    "congested-wifi": {"label": "Congested Wi-Fi", "rtt_ms": 100, "jitter_ms": 20, "loss_pct": 1, "rate_kbit": 10000},
    "satellite": {"label": "Satellite (geostationary)", "rtt_ms": 600, "jitter_ms": 20, "loss_pct": 0.5, "rate_kbit": 5000},
    "lossy": {"label": "Very lossy link", "rtt_ms": 40, "jitter_ms": 0, "loss_pct": 10, "rate_kbit": 0},
}

KEM_STEPS = (("client", "keygen"), ("server", "encaps"), ("client", "decaps"))


def _number(x: float) -> str:
    return f"{x:g}"


def netem_args(rtt_ms: float, jitter_ms: float = 0, loss_pct: float = 0, rate_kbit: float = 0) -> str:
    """tc netem arguments for each direction; "" when nothing is added.

    ``rtt_ms`` is the round trip, so each direction gets half. ``jitter_ms`` is how much each
    one-way delay varies (netem's second delay value). ``rate_kbit`` 0 means unlimited.
    """
    for name, value, top in (("rtt_ms", rtt_ms, 10_000), ("jitter_ms", jitter_ms, 5_000),
                             ("loss_pct", loss_pct, 100), ("rate_kbit", rate_kbit, 10_000_000)):
        if not 0 <= value <= top:
            raise ValueError(f"{name} must be between 0 and {top}, got {value}")
    parts = []
    one_way = rtt_ms / 2
    if one_way or jitter_ms:
        parts.append(f"delay {_number(one_way)}ms" + (f" {_number(jitter_ms)}ms" if jitter_ms else ""))
    if loss_pct:
        parts.append(f"loss {_number(loss_pct)}%")
    if rate_kbit:
        parts.append(f"rate {_number(rate_kbit)}kbit")
    return " ".join(parts)


def condition_name(profile: str | None, args: str) -> str:
    """A file-safe name: the profile's, or one built from the settings when they were changed."""
    if not args:
        return "baseline"
    if profile in PROFILES and profile != "baseline":
        p = PROFILES[profile]
        if netem_args(p["rtt_ms"], p["jitter_ms"], p["loss_pct"], p["rate_kbit"]) == args:
            return profile
    return "custom-" + re.sub(r"[^A-Za-z0-9.%]+", "-", args).strip("-")


def scenario(backend) -> dict:
    """The KEM key exchange for this implementation: who runs what, and the message sizes."""
    ops = backend.spec.operations
    missing = [op for _, op in KEM_STEPS if op not in ops]

    def size(op: str, direction: str, field: str):
        if op not in ops:
            return None
        fields = ops[op].outputs if direction == "out" else ops[op].inputs
        return next((f.length for f in fields if f.name == field), None)

    return {
        "algorithm": backend.spec.name,
        "implementation": backend.info.as_dict(),
        "steps": [{"side": side, "operation": op, "present": op in ops} for side, op in KEM_STEPS],
        "missing": missing,
        "messages": [
            {"from": "client", "name": "ek", "what": "encapsulation (public) key", "bytes": size("keygen", "out", "ek")},
            {"from": "server", "name": "c", "what": "ciphertext", "bytes": size("encaps", "out", "c")},
            {"from": "client", "name": "confirm", "what": "SHA3-256 of the shared secret (not the secret)", "bytes": 32},
        ],
    }


class JobBusy(RuntimeError):
    pass


class Jobs:
    """At most one experiment at a time (the Docker containers and network have fixed names)."""

    def __init__(self, results: Path, run_local: Callable | None = None, run_docker: Callable | None = None):
        self.results = results
        self._run_local = run_local
        self._run_docker = run_docker
        self._lock = threading.Lock()
        self.current: dict | None = None

    # -- what the screen sees --------------------------------------------------------------

    def status(self) -> dict | None:
        with self._lock:
            return None if self.current is None else {k: v for k, v in self.current.items() if k != "_thread"}

    def _update(self, **changes) -> None:
        with self._lock:
            self.current.update(changes)

    def _log(self, line: str) -> None:
        with self._lock:
            self.current["log"] = (self.current["log"] + [line])[-12:]

    # -- starting a run ----------------------------------------------------------------------

    def start(self, *, backend: str, where: str, conditions: dict[str, str], trials: int, warmup: int,
              timeout: float) -> dict:
        if where not in ("docker", "local"):
            raise ValueError("where must be 'docker' or 'local'")
        if trials < 1 or warmup < 0:
            raise ValueError("trials must be at least 1 and warm-up at least 0")
        with self._lock:
            if self.current is not None and self.current["state"] == "running":
                raise JobBusy("an experiment is already running; wait for it to finish")
            names = list(conditions) if where == "docker" else ["local (no netem)"]
            self.current = {
                "id": datetime.now().strftime("%Y%m%d-%H%M%S"), "state": "running", "where": where,
                "backend": backend, "conditions": names, "netem": conditions if where == "docker" else {},
                "condition": names[0], "condition_index": 0, "done": 0, "per_condition": warmup + trials,
                "trials": trials, "warmup": warmup, "log": [], "error": None, "saved": [],
                "started": time.time(), "seconds": 0.0,
            }
            thread = threading.Thread(target=self._run, args=(backend, where, conditions, trials, warmup, timeout),
                                      daemon=True)
            self.current["_thread"] = thread
        thread.start()
        return self.status()

    def wait(self, limit: float = 60.0) -> None:
        """For tests: block until the current run is over."""
        thread = self.current and self.current.get("_thread")
        if thread:
            thread.join(limit)

    def _run(self, backend, where, conditions, trials, warmup, timeout) -> None:
        try:
            if where == "local":
                saved = self._local(backend, trials, warmup, timeout)
            else:
                saved = self._docker(backend, conditions, trials, warmup, timeout)
            self._update(state="done", saved=saved)
        except Exception as exc:   # the screen shows the reason; the server keeps running (NFR-04)
            self._update(state="failed", error=f"{type(exc).__name__}: {exc}")
            self._log(traceback.format_exc(limit=1).strip().splitlines()[-1])
        finally:
            self._update(seconds=time.time() - self.current["started"])

    def _local(self, backend, trials, warmup, timeout) -> list[str]:
        run = self._run_local
        if run is None:
            from cipherlab.simulation.experiment import run_experiment as run

        def progress(record: dict) -> None:
            label = "warm-up" if record["warmup"] else "trial"
            self._update(done=self.current["done"] + 1)
            self._log(f"{label} {record['trial']}: {record['status']}, {record['total']['wall_ns'] / 1e6:.1f} ms")

        report = run(backend, trials=trials, warmup=warmup, timeout=timeout, progress=progress)
        folder = self.results / f"experiment-{backend}-{self.current['id']}"
        folder.mkdir(parents=True, exist_ok=True)
        report.write_json(folder / "report.json")
        (folder / "report.txt").write_text(report.to_text(), encoding="utf-8")
        return [f"{folder.name}/report"]

    def _docker(self, backend, conditions, trials, warmup, timeout) -> list[str]:
        run = self._run_docker
        if run is None:
            from cipherlab.simulation.netem import run_netem as run
        names = list(conditions)

        def echo(line: str) -> None:
            if line.startswith("condition "):
                name = line.split(":")[0][len("condition "):]
                self._update(condition=name, condition_index=names.index(name) if name in names else 0, done=0)
            elif line.lstrip().startswith(("trial ", "warm-up ")):
                self._update(done=self.current["done"] + 1)
            self._log(line.strip())

        folder = self.results / f"netem-{backend}-{self.current['id']}"
        run(backend, conditions, trials=trials, warmup=warmup, timeout=timeout, out=folder, echo=echo)
        return [f"{folder.name}/{name}" for name in names]
