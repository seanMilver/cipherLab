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
