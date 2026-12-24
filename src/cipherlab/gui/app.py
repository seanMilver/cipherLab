"""The local web server behind the CipherLab GUI.

The browser shows the four screens (built from ``web/`` with React). For every action it asks
this server over HTTP, and the server calls the same Python functions as the ``cipherlab``
command line. No logic is copied into the GUI, so the GUI and the CLI always give the same
results (NFR-02).

The server listens only on 127.0.0.1: nothing is reachable from other computers (NFR-06).
"""

from __future__ import annotations

import platform
import time
from dataclasses import replace
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from cipherlab import __version__

STATIC = Path(__file__).parent / "static"   # where `npm run build` in web/ puts the screens
ROOT = Path(__file__).resolve().parents[3]  # the repository folder

# The Help tab: page name -> (title, file in docs/). Only these files can be read.
HELP_PAGES = {
    "using-the-gui": ("Using CipherLab", "using-the-gui.md"),
    "writing-specs": ("Writing specs: a guide", "writing-specs.md"),
    "dsl-spec": ("Language reference", "dsl-spec.md"),
}

NOT_BUILT = """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>CipherLab</title></head>
<body style="font-family:Segoe UI,Arial,sans-serif;padding:40px;color:#14213D">
<h2>The CipherLab screens are not built yet</h2>
<p>The server is running. To build the screens once, in the repository folder run:</p>
<pre>cd web
npm install
npm run build</pre>
<p>then reload this page. While developing the screens, use <code>npm run dev</code> in <code>web/</code> instead.</p>
</body></html>"""


class ConformanceRequest(BaseModel):
    """What screen 2 sends when you press "Run tests" (or "Re-run this case")."""
    backend: str = "dsl"
    operations: list[str] | None = None   # None: every operation in the vector file
    limit: int | None = None              # cases per group; None: all of them
    cases: list[str] | None = None        # e.g. ["encapDecap tc77"]: re-run only these, not saved


class ExperimentRequest(BaseModel):
    """What screen 3 sends when you press "Run experiment"."""
    backend: str = "dsl"
    where: str = "docker"                 # "docker" (with network conditions) or "local"
    profile: str | None = None            # the profile the settings started from, for the name
    rtt_ms: float = 0                     # round trip; each direction gets half
    jitter_ms: float = 0                  # variation of each one-way delay
    loss_pct: float = 0                   # each direction
    rate_kbit: float = 0                  # each direction; 0 = unlimited
    trials: int = 30
    warmup: int = 1
    timeout_s: float = 60.0
    with_baseline: bool = True            # also run "no impairment", to compare with on screen 4


class SpecRequest(BaseModel):
    source: str
    path: str | None = None


class QuickRunRequest(BaseModel):
    source: str
    algorithm: str
    inputs: dict[str, str]                # hex


def _docker_status() -> dict:
    import subprocess
    try:
        proc = subprocess.run(["docker", "version", "--format", "{{.Server.Version}}"],
                              capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.SubprocessError):
        return {"running": False, "reason": "the docker command was not found"}
    if proc.returncode != 0:
        return {"running": False, "reason": "Docker is installed but not running (start Docker Desktop)"}
    return {"running": True, "version": proc.stdout.strip()}


def create_app(results_dir: Path | None = None, jobs=None, spec_root: Path | None = None) -> FastAPI:
    from cipherlab.gui.experiments import Jobs

    app = FastAPI(title="CipherLab", version=__version__)
    results = results_dir or ROOT / "benchmark_results"
    jobs = jobs or Jobs(results)
    specs_at = spec_root or ROOT

    @app.get("/api/info")
    def info() -> dict:
        """What the top bar and status bar show: versions, commit and the backends to choose from."""
        from cipherlab.backends.registry import MLKEM_BACKENDS
        from cipherlab.demo import _git_commit

        return {
            "cipherlab": __version__,
            "git_commit": _git_commit(),
            "python": platform.python_version(),
            "project": "ML-KEM-768",
            "backends": list(MLKEM_BACKENDS),
        }

    @app.get("/api/conformance/options")
    def conformance_options() -> dict:
        """The choices on screen 2: the reference vectors and how many cases each operation has."""
        from cipherlab.backends.registry import MLKEM_BACKENDS
        from cipherlab.conformance import load_mlkem_acvp

        suite = load_mlkem_acvp()
        operations: dict[str, int] = {}
        for case in suite.cases:
            operations[case.operation] = operations.get(case.operation, 0) + 1
        return {"algorithm": suite.algorithm, "source": suite.source, "version": suite.version,
                "links": list(suite.links), "cases": len(suite.cases), "operations": operations,
                "backends": list(MLKEM_BACKENDS)}

    @app.post("/api/conformance")
    def conformance(request: ConformanceRequest) -> dict:
        """Run the NIST vectors on one backend: the same run_suite as `cipherlab conformance`.

        A full run is saved to benchmark_results/conformance-<backend>-<time>/report.json, so
        screen 4 can show and compare it later (FR-09). Re-running single cases is not saved.
        """
        from cipherlab.backends import BackendError
        from cipherlab.backends.registry import make_mlkem_backend
        from cipherlab.conformance import load_mlkem_acvp, run_suite

        try:
            backend = make_mlkem_backend(request.backend)
        except (ValueError, BackendError) as exc:
            raise HTTPException(400, str(exc)) from exc
        suite = load_mlkem_acvp()
        cases = suite.cases
        if request.operations is not None:
            cases = tuple(c for c in cases if c.operation in request.operations)
        if request.cases is not None:
            cases = tuple(c for c in cases if c.label in request.cases)
        if not cases:
            raise HTTPException(400, "no test cases match this choice")

        start = time.perf_counter()
        report = run_suite(backend, replace(suite, cases=cases), limit=request.limit)
        data = report.to_dict()
        data["seconds"] = time.perf_counter() - start
        data["saved"] = None
        if request.cases is None:
            stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
            folder = results / f"conformance-{request.backend}-{stamp}"
            folder.mkdir(parents=True, exist_ok=True)
            report.write_json(folder / "report.json")
            data["saved"] = str(folder.relative_to(results.parent)) if folder.is_relative_to(results.parent) \
                else str(folder)
        return data

    @app.get("/api/experiments")
    def experiments() -> list[dict]:
        """Every saved experiment for screen 4, newest first."""
        from cipherlab.gui.results import list_experiments
        return list_experiments(results)

    @app.get("/api/experiment")
    def experiment(id: str) -> dict:
        """One saved experiment with its traceability (which build, which NIST run, which image)."""
        from cipherlab.gui.results import ResultNotFound, load_experiment
        try:
            return load_experiment(results, id)
        except ResultNotFound as exc:
            raise HTTPException(404, str(exc)) from exc

    @app.get("/api/experiment/file")
    def experiment_file(id: str):
        """The saved report file itself, with every trial ("Export JSON")."""
        from cipherlab.gui.results import ResultNotFound, experiment_path
        try:
            path = experiment_path(results, id)
        except ResultNotFound as exc:
            raise HTTPException(404, str(exc)) from exc
        return FileResponse(path, media_type="application/json",
                            filename=id.replace("/", "_") + ".json")

    @app.get("/api/scenario")
    def scenario(backend: str = "dsl") -> dict:
        """Screen 3's diagram: who runs which operation, message sizes, and anything missing."""
        from cipherlab.backends import BackendError
        from cipherlab.backends.registry import make_mlkem_backend
        from cipherlab.gui.experiments import PROFILES, scenario as kem_scenario
        try:
            data = kem_scenario(make_mlkem_backend(backend))
        except (ValueError, BackendError) as exc:
            raise HTTPException(400, str(exc)) from exc
        return {**data, "profiles": PROFILES, "docker": _docker_status()}

    @app.post("/api/run-experiment")
    def run_experiment(request: ExperimentRequest) -> dict:
        """Start an experiment in the background; follow it with GET /api/job."""
        from cipherlab.backends.registry import MLKEM_BACKENDS
        from cipherlab.gui.experiments import JobBusy, condition_name, netem_args
        if request.backend not in MLKEM_BACKENDS:
            raise HTTPException(400, f"unknown backend {request.backend!r}")
        try:
            args = netem_args(request.rtt_ms, request.jitter_ms, request.loss_pct, request.rate_kbit)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        conditions = {}
        if request.with_baseline or not args:
            conditions["baseline"] = ""
        if args:
            conditions[condition_name(request.profile, args)] = args
        if request.where == "docker" and not _docker_status()["running"]:
            raise HTTPException(409, _docker_status()["reason"])
        try:
            return jobs.start(backend=request.backend, where=request.where, conditions=conditions,
                              trials=request.trials, warmup=request.warmup, timeout=request.timeout_s)
        except JobBusy as exc:
            raise HTTPException(409, str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.get("/api/job")
    def job() -> dict | None:
        """The running (or last) experiment: progress, recent log lines, saved results."""
        return jobs.status()

    # ---- screen 1: spec editor --------------------------------------------------------------
    def _spec_call(function, *args):
        from cipherlab.gui.specs import SpecError
        try:
            return function(*args)
        except SpecError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.get("/api/help")
    def help_pages() -> list[dict]:
        """The Help tab's pages: the guides in docs/, shown as they are in the repository."""
        return [{"name": name, "title": title} for name, (title, _) in HELP_PAGES.items()]

    @app.get("/api/help/{name}")
    def help_page(name: str) -> dict:
        if name not in HELP_PAGES:
            raise HTTPException(404, f"no help page {name!r}")
        title, file = HELP_PAGES[name]
        try:
            text = (ROOT / "docs" / file).read_text(encoding="utf-8")
        except OSError as exc:
            raise HTTPException(404, f"docs/{file} is missing") from exc
        return {"name": name, "title": title, "file": f"docs/{file}", "markdown": text}

    @app.get("/api/specs")
    def specs() -> list[dict]:
        from cipherlab.gui.specs import list_specs
        return list_specs(specs_at)

    @app.get("/api/spec")
    def spec(path: str) -> dict:
        from cipherlab.gui.specs import read_spec
        return _spec_call(read_spec, path, specs_at)

    @app.post("/api/spec/check")
    def spec_check(request: SpecRequest) -> dict:
        """Sean's compiler on the editor's text: the algorithm blocks, or the error and where."""
        from cipherlab.gui.specs import check_source
        return check_source(request.source)

    @app.post("/api/spec/save")
    def spec_save(request: SpecRequest) -> dict:
        from cipherlab.gui.specs import save_version
        if not request.path:
            raise HTTPException(400, "path is required")
        return _spec_call(save_version, request.path, request.source, specs_at)

    @app.post("/api/spec/new")
    def spec_new(name: str) -> dict:
        from cipherlab.gui.specs import new_spec
        return _spec_call(new_spec, name, specs_at)

    @app.post("/api/spec/run")
    def spec_run(request: QuickRunRequest) -> dict:
        from cipherlab.gui.specs import quick_run
        return _spec_call(quick_run, request.source, request.algorithm, request.inputs)

    if (STATIC / "index.html").is_file():
        app.mount("/assets", StaticFiles(directory=STATIC / "assets", check_dir=False), name="assets")

        @app.get("/{path:path}", include_in_schema=False)
        def page(path: str):
            # React switches screens in the browser; every page address gets the same index.html.
            return FileResponse(STATIC / "index.html")
    else:
        @app.get("/{path:path}", include_in_schema=False)
        def not_built(path: str):
            return HTMLResponse(NOT_BUILT)

    return app


def main(host: str = "127.0.0.1", port: int = 8000, open_browser: bool = True) -> int:
    import threading
    import webbrowser

    import uvicorn

    url = f"http://{host}:{port}"
    print(f"CipherLab GUI on {url}  (Ctrl+C to stop)")
    if open_browser:
        threading.Timer(1.0, webbrowser.open, args=(url,)).start()
    uvicorn.run(create_app(), host=host, port=port, log_level="warning")
    return 0
