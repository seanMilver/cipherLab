"""The GUI's local web server answers the screens (needs the optional "gui" packages)."""

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi.testclient import TestClient

from cipherlab.gui.app import create_app


def test_info_names_the_versions_and_backends():
    data = TestClient(create_app()).get("/api/info").json()
    assert data["project"] == "ML-KEM-768"
    assert data["backends"] == ["dsl", "interpreter", "openssl"]
    assert data["cipherlab"] and data["python"] and data["git_commit"]


def test_any_page_address_gets_a_page():
    response = TestClient(create_app()).get("/some/screen")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]


def test_conformance_options_list_the_operations():
    data = TestClient(create_app()).get("/api/conformance/options").json()
    assert data["cases"] == 80
    assert data["operations"]["encaps"] == 25 and "keygen" in data["operations"]


def test_conformance_run_is_saved_and_rerun_is_not(tmp_path):
    client = TestClient(create_app(results_dir=tmp_path / "benchmark_results"))
    full = client.post("/api/conformance", json={"backend": "dsl", "operations": ["keygen"], "limit": 1}).json()
    assert full["counts"]["match"] == 1 and full["counts"]["failed"] == 0
    assert all(r["operation"] == "keygen" for r in full["results"])
    assert full["saved"] and len(list((tmp_path / "benchmark_results").glob("conformance-dsl-*/report.json"))) == 1

    first = full["results"][0]["case"]
    again = client.post("/api/conformance", json={"backend": "dsl", "cases": [first]}).json()
    assert [r["case"] for r in again["results"]] == [first] and again["saved"] is None
    assert len(list((tmp_path / "benchmark_results").glob("conformance-*"))) == 1


def test_conformance_rejects_unknown_backend_and_empty_choice():
    client = TestClient(create_app())
    assert client.post("/api/conformance", json={"backend": "nope"}).status_code == 400
    assert client.post("/api/conformance", json={"cases": ["no such case"]}).status_code == 400


def test_experiment_endpoints(tmp_path):
    client = TestClient(create_app(results_dir=tmp_path / "benchmark_results"))
    assert client.get("/api/experiments").json() == []
    assert client.get("/api/experiment", params={"id": "nope/none"}).status_code == 404


def test_export_gives_the_saved_file_and_nothing_else(tmp_path):
    import json
    root = tmp_path / "benchmark_results"
    (root / "demo-dsl-1").mkdir(parents=True)
    report = {"setup": {"client": {}}, "summary": {"times_ms": {}}, "trials": [{"trial": 0}]}
    (root / "demo-dsl-1" / "2-client-server.json").write_text(json.dumps(report))
    (tmp_path / "secret.json").write_text("{}")
    client = TestClient(create_app(results_dir=root))
    assert client.get("/api/experiment/file", params={"id": "demo-dsl-1/2-client-server"}).json() == report
    assert client.get("/api/experiment/file", params={"id": "../secret"}).status_code == 404


def test_a_real_local_experiment_through_the_api(tmp_path):
    import time
    from cipherlab.gui.results import load_experiment
    results = tmp_path / "benchmark_results"
    client = TestClient(create_app(results_dir=results))
    started = client.post("/api/run-experiment", json={"backend": "dsl", "where": "local", "trials": 2, "warmup": 0})
    assert started.status_code == 200
    deadline = time.monotonic() + 60
    while client.get("/api/job").json()["state"] == "running" and time.monotonic() < deadline:
        time.sleep(0.2)
    job = client.get("/api/job").json()
    assert job["state"] == "done", job
    report = load_experiment(results, job["saved"][0])
    assert report["summary"]["status"]["completed"] == 2 and report["condition"] == "local (no netem)"


def test_experiment_settings_are_checked():
    client = TestClient(create_app())
    assert client.post("/api/run-experiment", json={"backend": "nope"}).status_code == 400
    assert client.post("/api/run-experiment", json={"where": "local", "loss_pct": 200}).status_code == 400
    scenario = client.get("/api/scenario", params={"backend": "dsl"}).json()
    assert scenario["missing"] == [] and "congested-wifi" in scenario["profiles"]


def test_help_pages_are_the_guides_in_docs():
    client = TestClient(create_app())
    pages = client.get("/api/help").json()
    assert [p["name"] for p in pages] == ["using-the-gui", "writing-specs", "dsl-spec"]
    page = client.get("/api/help/writing-specs").json()
    assert page["file"] == "docs/writing-specs.md" and page["markdown"].startswith("# Writing specs")
    assert client.get("/api/help/README").status_code == 404
    assert client.get("/api/help/requirements").status_code == 404   # only the listed pages
    for path in ("/api/help/..%2FREADME", "/api/help/../../README.md"):   # never another file
        response = client.get(path)
        assert "markdown" not in response.text and "## The GUI" not in response.text
