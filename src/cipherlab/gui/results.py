"""Finding and reading saved results for screen 4 (Report & compare, FR-08, FR-09).

Every run already saves its report as JSON under benchmark_results/:

* ``netem-<backend>-<time>/<condition>.json`` -- one experiment per network condition, with
  ``combined.json`` next to it (Docker image, software versions);
* ``demo-<backend>-<time>/2-client-server.json`` -- the demo's experiment;
* ``experiment-<backend>-<time>/report.json`` -- an experiment started from screen 3;
* ``conformance-<backend>-<time>/report.json`` -- a match report from screen 2.

An experiment is identified by its path below benchmark_results without ".json", for example
``netem-dsl-20261222-100644/baseline``. Nothing here measures anything: it only reads files.
"""

from __future__ import annotations

import json
from pathlib import Path

from cipherlab.simulation.experiment import percentile

__all__ = ["experiment_path", "list_experiments", "load_experiment", "ResultNotFound"]

SKIP_SUFFIXES = (".client.json",)   # the client's raw copy; <condition>.json is the final report


class ResultNotFound(LookupError):
    pass


def _read(path: Path) -> dict | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _is_experiment(data: dict | None) -> bool:
    return bool(data) and "setup" in data and "times_ms" in data.get("summary", {})


def _implementation(setup: dict) -> dict:
    client = setup.get("client", {})
    return {key: client.get(key, "") for key in ("name", "version", "engine", "source")}


def _condition(setup: dict) -> dict:
    condition = setup.get("condition") or {}
    if not condition:   # run without Docker: on this computer, no network conditions
        return {"name": "local (no netem)", "netem_each_direction": "none", "docker": False}
    return {**condition, "docker": True}


OPERATIONS = ("keygen", "encaps", "decaps")


def _medians(data: dict) -> dict:
    """The medians screen 4's overview compares, in milliseconds (None when not measured)."""
    t = data["summary"]["times_ms"]
    med = {op: t.get(f"{op} wall", {}).get("median") for op in OPERATIONS}
    network = t.get("other wall")
    if network is None:
        # Reports saved before "other wall" was added: work it out from the trials, as it is now.
        parts = [row["network"] for row in _trial_rows(data)
                 if row["network"] is not None and row["status"] == "completed"]
        network = {"median": percentile(parts, 50), "p95": percentile(parts, 95)} if parts else {}
    return {
        **med,
        "computing": sum(med.values()) if all(v is not None for v in med.values()) else None,
        "network": network.get("median"),
        "network_p95": network.get("p95"),
        "total_p95": t.get("total wall", {}).get("p95"),
        "total_min": t.get("total wall", {}).get("min"),
        "total_max": t.get("total wall", {}).get("max"),
    }


def _entry(results: Path, path: Path, data: dict) -> dict:
    setup, summary = data["setup"], data["summary"]
    total = summary["times_ms"].get("total wall", {})
    condition = _condition(setup)
    return {
        "id": path.relative_to(results).with_suffix("").as_posix(),
        "folder": path.parent.name,
        "condition": _condition(setup)["name"],
        "implementation": _implementation(setup),
        "backend": backend_name(_implementation(setup)),
        "started": setup.get("started", ""),
        "trials": summary.get("trials"),
        "success_rate": summary.get("success_rate"),
        "total_median_ms": total.get("median"),
        "netem": condition.get("netem_each_direction", "none"),
        "docker": condition["docker"],
        "medians_ms": _medians(data),
        "bytes": summary.get("bytes", {}),
    }


def _ms(part: dict | None, key: str = "wall_ns") -> float | None:
    return None if not part or part.get(key) is None else part[key] / 1e6


def _trial_rows(data: dict) -> list[dict]:
    """Every measured trial (warm-up left out, as in the summary), in milliseconds.

    "network" is the exchange minus its three operations, the same "other wall" the
    summary reports: network delay, resending and connection set-up.
    """
    rows = []
    for trial in data.get("trials", []):
        if trial.get("warmup"):
            continue
        row = {"trial": trial.get("trial"), "status": trial.get("status")}
        for op in OPERATIONS:
            row[op] = _ms(trial.get(op))
        row["total"] = _ms(trial.get("total"))
        ops = [row[op] for op in OPERATIONS]
        row["network"] = row["total"] - sum(ops) if row["total"] is not None and None not in ops else None
        rows.append(row)
    return rows


def list_experiments(results: Path) -> list[dict]:
    """Every saved experiment, newest first."""
    results = results.resolve()
    if not results.is_dir():
        return []
    found = []
    for path in results.glob("*/*.json"):
        if path.name.endswith(SKIP_SUFFIXES) or path.name == "combined.json":
            continue
        data = _read(path)
        if _is_experiment(data):
            found.append(_entry(results, path, data))
    found.sort(key=lambda e: (e["started"], e["id"]), reverse=True)
    return found


def _safe_path(results: Path, experiment_id: str) -> Path:
    path = (results / f"{experiment_id}.json").resolve()
    if not path.is_relative_to(results) or not path.is_file():
        raise ResultNotFound(f"no saved experiment {experiment_id!r}")
    return path


def experiment_path(results: Path, experiment_id: str) -> Path:
    """The file of a saved experiment; only experiment reports inside the results folder."""
    path = _safe_path(results.resolve(), experiment_id)
    if not _is_experiment(_read(path)):
        raise ResultNotFound(f"{experiment_id!r} is not an experiment report")
    return path


def _matching_conformance(results: Path, implementation: dict) -> dict | None:
    """The latest saved NIST match report of exactly this build and engine (traceability, NFR-02)."""
    best = None
    for path in results.glob("*/*.json"):
        data = _read(path)
        if not data or "counts" not in data or "backend" not in data:
            continue
        backend = data["backend"]
        if (backend.get("version"), backend.get("engine")) != (implementation["version"], implementation["engine"]):
            continue
        if best is None or data.get("started", "") > best[1].get("started", ""):
            best = (path, data)
    if best is None:
        return None
    path, data = best
    return {"report": path.relative_to(results).as_posix(), "started": data.get("started"),
            "counts": data["counts"], "reference": data.get("reference", {}).get("version")}


def backend_name(implementation: dict) -> str:
    """The --backend name that builds this implementation again."""
    if implementation.get("engine", "").startswith("cipherlab-interpreter"):
        return "interpreter"
    if implementation.get("name", "").startswith("cipherlab"):
        return "dsl"
    return implementation.get("name", "dsl")


def _reproduce(entry: dict, setup: dict, summary: dict, combined: dict | None) -> str:
    """The command that runs this experiment again with the same settings."""
    backend = backend_name(entry["implementation"])
    trials = summary.get("trials", 30)
    warmup = setup.get("warmup", 1)
    if combined is not None:
        condition = setup["condition"]
        netem = condition.get("netem_each_direction", "none")
        name = condition["name"]
        spec = name if netem == "none" or name in _known_conditions() else f"{name}={netem}"
        return f'cipherlab netem --backend {backend} --conditions "{spec}" --trials {trials} --warmup {warmup}'
    return f"cipherlab simulate --backend {backend} --trials {trials} --warmup {warmup}"


def _known_conditions() -> set[str]:
    from cipherlab.simulation.netem import CONDITIONS
    return set(CONDITIONS)


def load_experiment(results: Path, experiment_id: str) -> dict:
    """One experiment report, plus what screen 4 shows next to it."""
    results = results.resolve()
    path = _safe_path(results, experiment_id)
    data = _read(path)
    if not _is_experiment(data):
        raise ResultNotFound(f"{experiment_id!r} is not an experiment report")
    setup, summary = data["setup"], data["summary"]
    entry = _entry(results, path, data)
    combined = _read(path.parent / "combined.json")
    return {
        **entry,
        "setup": setup,
        "summary": summary,
        "condition_details": _condition(setup),
        "docker": None if combined is None else {
            "image": combined.get("image"), "image_id": combined.get("image_id"),
            "base_image": combined.get("base_image"), "versions": combined.get("versions", []),
        },
        "conformance": _matching_conformance(results, entry["implementation"]),
        "reproduce": _reproduce(entry, setup, summary, combined),
        "trial_count": len(data.get("trials", [])),
        "trial_rows": _trial_rows(data),
    }
