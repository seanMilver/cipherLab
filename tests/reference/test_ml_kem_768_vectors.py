"""ML-KEM-768 (FIPS 203) written in the DSL, checked against the NIST ACVP vectors.

A run of KeyGen, Encaps or Decaps takes about a second, so only the first two
vectors of each run by default. The others are marked ``slow``; ``pytest -m ""``
runs all of them.
"""

import json
from pathlib import Path

import pytest

from cipherlab.compiler.compiler import compile_source
from cipherlab.runtime.runtime import execute

ROOT = Path(__file__).parents[2]
VECTORS = json.loads((ROOT / "tests" / "fixtures" / "ml_kem_768_acvp.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def ml_kem():
    return compile_source((ROOT / "examples" / "ml_kem" / "ml_kem_768.cdsl").read_text(encoding="utf-8"))


def cases(group: str, fast: int | None = None):
    """The vectors of a group; those after the first ``fast`` ones are marked slow."""
    return [
        pytest.param(case, id=f"tc{case['tcId']}",
                     marks=[pytest.mark.slow] if fast is not None and i >= fast else [])
        for i, case in enumerate(VECTORS[group])
    ]


def run(module, algorithm: str, case: dict, *inputs: str) -> dict[str, str]:
    outputs = execute(module, {name: bytes.fromhex(case[name]) for name in inputs}, algorithm=algorithm)
    return {name: value.hex().upper() for name, value in outputs.items()}


def test_vector_file_is_complete():
    counts = {name: len(group) for name, group in VECTORS.items() if name not in ("source", "note")}
    assert counts == {"keyGen": 25, "encapsulation": 25, "decapsulation": 10,
                      "encapsulationKeyCheck": 10, "decapsulationKeyCheck": 10}
    # The two decapsulation cases that run by default cover both outcomes.
    assert {case["reason"] for case in VECTORS["decapsulation"][:2]} == {
        "valid decapsulation", "modified ciphertext"}


@pytest.mark.parametrize("case", cases("keyGen", fast=2))
def test_keygen(ml_kem, case):
    assert run(ml_kem, "KeyGen", case, "d", "z") == {"ek": case["ek"], "dk": case["dk"]}


@pytest.mark.parametrize("case", cases("encapsulation", fast=2))
def test_encaps(ml_kem, case):
    assert run(ml_kem, "Encaps", case, "ek", "m") == {"k": case["k"], "c": case["c"]}


@pytest.mark.parametrize("case", cases("decapsulation", fast=2))
def test_decaps(ml_kem, case):
    assert run(ml_kem, "Decaps", case, "dk", "c") == {"k": case["k"]}


@pytest.mark.parametrize("case", cases("encapsulationKeyCheck"))
def test_encapsulation_key_check(ml_kem, case):
    assert run(ml_kem, "CheckEncapsKey", case, "ek") == {"valid": "01" if case["testPassed"] else "00"}


@pytest.mark.parametrize("case", cases("decapsulationKeyCheck"))
def test_decapsulation_key_check(ml_kem, case):
    assert run(ml_kem, "CheckDecapsKey", case, "dk") == {"valid": "01" if case["testPassed"] else "00"}
