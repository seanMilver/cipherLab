"""ML-KEM-768 (FIPS 203) written in the DSL, checked against the NIST ACVP vectors.

All vectors run on the default engine (the program translated to Python). The interpreter
needs about a second for each KeyGen, Encaps or Decaps, so it runs only the first two of each
by default. The others are marked ``slow``; ``pytest -m ""`` runs all of them.
"""

import json
from pathlib import Path

import pytest

from cipherlab.compiler.compiler import compile_source
from cipherlab.runtime.runtime import ENGINES, execute

ROOT = Path(__file__).parents[2]
VECTORS = json.loads((ROOT / "tests" / "fixtures" / "ml_kem_768_acvp.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def ml_kem():
    return compile_source((ROOT / "examples" / "ml_kem" / "ml_kem_768.cdsl").read_text(encoding="utf-8"))


def cases(group: str, fast: int | None = None):
    """Every vector of a group on each engine; the interpreter's after the first ``fast`` are marked slow."""
    return [
        pytest.param(engine, case, id=f"{engine}-tc{case['tcId']}",
                     marks=[pytest.mark.slow] if engine == "interpreter" and fast is not None and i >= fast else [])
        for engine in ENGINES for i, case in enumerate(VECTORS[group])
    ]


def run(module, engine: str, algorithm: str, case: dict, *inputs: str) -> dict[str, str]:
    outputs = execute(module, {name: bytes.fromhex(case[name]) for name in inputs}, algorithm=algorithm,
                      engine=engine)
    return {name: value.hex().upper() for name, value in outputs.items()}


def test_vector_file_is_complete():
    counts = {name: len(group) for name, group in VECTORS.items() if name not in ("source", "note")}
    assert counts == {"keyGen": 25, "encapsulation": 25, "decapsulation": 10,
                      "encapsulationKeyCheck": 10, "decapsulationKeyCheck": 10}
    # The two decapsulation cases that run by default cover both outcomes.
    assert {case["reason"] for case in VECTORS["decapsulation"][:2]} == {
        "valid decapsulation", "modified ciphertext"}


@pytest.mark.parametrize("engine, case", cases("keyGen", fast=2))
def test_keygen(ml_kem, engine, case):
    assert run(ml_kem, engine, "KeyGen", case, "d", "z") == {"ek": case["ek"], "dk": case["dk"]}


@pytest.mark.parametrize("engine, case", cases("encapsulation", fast=2))
def test_encaps(ml_kem, engine, case):
    assert run(ml_kem, engine, "Encaps", case, "ek", "m") == {"k": case["k"], "c": case["c"]}


@pytest.mark.parametrize("engine, case", cases("decapsulation", fast=2))
def test_decaps(ml_kem, engine, case):
    assert run(ml_kem, engine, "Decaps", case, "dk", "c") == {"k": case["k"]}


@pytest.mark.parametrize("engine, case", cases("encapsulationKeyCheck"))
def test_encapsulation_key_check(ml_kem, engine, case):
    assert run(ml_kem, engine, "CheckEncapsKey", case, "ek") == {"valid": "01" if case["testPassed"] else "00"}


@pytest.mark.parametrize("engine, case", cases("decapsulationKeyCheck"))
def test_decapsulation_key_check(ml_kem, engine, case):
    assert run(ml_kem, engine, "CheckDecapsKey", case, "dk") == {"valid": "01" if case["testPassed"] else "00"}
