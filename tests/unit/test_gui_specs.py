"""Screen 1: spec files, checking, saved versions and the quick run."""

import shutil
from pathlib import Path

import pytest

from cipherlab.gui.specs import SpecError, check_source, error_position, list_specs, new_spec, quick_run, \
    read_spec, save_version

EXAMPLES = Path(__file__).resolve().parents[2] / "examples"
SHA3 = (EXAMPLES / "hello_crypto" / "sha3_digest.cdsl").read_text(encoding="utf-8")


@pytest.fixture
def root(tmp_path):
    shutil.copytree(EXAMPLES / "hello_crypto", tmp_path / "examples" / "hello_crypto")
    return tmp_path


def test_error_position_is_read_from_the_message():
    assert error_position("Unknown value 'zz' at line 29, column 9") == ("Unknown value 'zz'", 29, 9)
    assert error_position("Unexpected end of input") == ("Unexpected end of input", None, None)
    assert error_position("Unexpected '{' at line 1, column 11; expected a name") == \
        ("Unexpected '{'; expected a name", 1, 11)


def test_check_gives_blocks_or_the_error_and_where():
    ok = check_source(SHA3)
    assert ok["ok"] and ok["algorithms"][0]["name"] == "Sha3Digest"
    assert ok["algorithms"][0]["outputs"] == [{"name": "digest", "type": "Bytes", "bytes": None}]
    bad = check_source(SHA3.replace("sha3_256(message)", "sha3_256(mesage)"))
    assert not bad["ok"] and bad["error"]["stage"] == "meaning"
    assert "mesage" in bad["error"]["message"] and bad["error"]["line"] == 9
    syntax = check_source("algorithm {")
    assert syntax["error"]["stage"] == "syntax" and syntax["error"]["line"] == 1


def test_mlkem_blocks_have_byte_sizes():
    blocks = {a["name"]: a for a in check_source((EXAMPLES / "ml_kem" / "ml_kem_768.cdsl").read_text())["algorithms"]}
    assert [(f["name"], f["bytes"]) for f in blocks["Encaps"]["inputs"]] == [("ek", 1184), ("m", 32)]


def test_only_cdsl_files_in_the_spec_folders(root):
    (root / "secret.cdsl").write_text("x")
    for bad in ["../secret.cdsl", "secret.cdsl", "examples/hello_crypto/../../secret.cdsl", "pyproject.toml"]:
        with pytest.raises(SpecError):
            read_spec(bad, root)
    assert [s["path"] for s in list_specs(root)] == ["examples/hello_crypto/sha3_digest.cdsl"]


def test_save_keeps_numbered_versions_and_refuses_broken_specs(root):
    path = "examples/hello_crypto/sha3_digest.cdsl"
    changed = SHA3.replace("First runnable", "Edited")
    saved = save_version(path, changed, root)
    assert [v["version"] for v in saved["versions"]] == [1, 2]       # v1 = the file as it was
    assert saved["saved_version"] == 2 and (root / path).read_text() == changed
    assert save_version(path, changed, root)["versions"][-1]["version"] == 2     # same text: no new version
    with pytest.raises(SpecError, match="fix the error"):
        save_version(path, "algorithm {", root)
    assert (root / path).read_text() == changed


def test_new_spec_from_the_template(root):
    created = new_spec("MyHash", root)
    assert created["path"] == "specs/myhash.cdsl" and check_source(created["source"])["ok"]
    with pytest.raises(SpecError):
        new_spec("MyHash", root)
    with pytest.raises(SpecError):
        new_spec("../evil", root)


def test_quick_run_and_its_time_limit():
    result = quick_run(SHA3, "Sha3Digest", {"message": "616263"})
    assert result["ok"] and result["outputs"]["digest"].startswith("3a985da74fe225b2")
    wrong = quick_run(SHA3, "Sha3Digest", {})
    assert not wrong["ok"] and "missing inputs" in wrong["error"]
    loop = ('algorithm L {\n kind = "x"\n parameter_set = "y"\n output o: [8]\n'
            ' let i: [8] = 0\n while 1 == 1 { i = i + 1 }\n return i\n}\n')
    assert "stopped after" in quick_run(loop, "L", {}, timeout=2)["error"]
