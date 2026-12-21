"""Reference test cases, read from a vector file into a form any backend can run.

A :class:`VectorCase` says which operation to run, with which inputs, and what
the reference says must come out. It knows nothing about the implementation;
the runner hands it to a backend through the uniform interface.

Two kinds of case:

* ``"answer"``    -- a known answer: the outputs must equal the reference byte for byte.
* ``"behaviour"`` -- the case checks how the algorithm behaves on bad input, e.g.
  ML-KEM decapsulation of a modified ciphertext must not fail but return the
  implicit-rejection key. The expected bytes are still compared exactly.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping

__all__ = ["VectorCase", "VectorSuite", "load_mlkem_acvp", "ACVP_VERSION", "MLKEM_768_FIXTURE"]

# The ACVP-Server release the vectors were taken from. The fixture's links point at
# "master"; its 80 cases were compared with the files at this tag (21.12): identical.
ACVP_VERSION = "ACVP-Server v1.1.0.44 (vsId 42)"

MLKEM_768_FIXTURE = Path(__file__).resolve().parents[3] / "tests" / "fixtures" / "ml_kem_768_acvp.json"


@dataclass(frozen=True)
class VectorCase:
    group: str                          # name of the group in the vector file, e.g. "keyGen"
    tc_id: int                          # NIST's test-case id, so a result can be traced back
    operation: str                      # operation in the AlgorithmSpec, e.g. "keygen"
    inputs: Mapping[str, bytes]
    expected: Mapping[str, bytes]
    kind: str = "answer"                # "answer" or "behaviour"
    note: str = ""                      # NIST's reason, e.g. "modified ciphertext"

    @property
    def label(self) -> str:
        return f"{self.group} tc{self.tc_id}"


@dataclass(frozen=True)
class VectorSuite:
    algorithm: str                      # must equal the backend's spec.name
    source: str                         # where the vectors come from
    version: str                        # the pinned release of that source
    cases: tuple[VectorCase, ...]
    links: tuple[str, ...] = field(default_factory=tuple)


# Each group in the ACVP fixture: (operation, input names, expected output names).
# The key-check groups ask "is this key valid?". They are kept as cases, but the
# ML-KEM spec has no such operation yet, so the runner reports them as not tested.
_MLKEM_GROUPS = {
    "keyGen": ("keygen", ("d", "z"), ("ek", "dk")),
    "encapsulation": ("encaps", ("ek", "m"), ("k", "c")),
    "decapsulation": ("decaps", ("dk", "c"), ("k",)),
    "encapsulationKeyCheck": ("check_ek", ("ek",), ("valid",)),
    "decapsulationKeyCheck": ("check_dk", ("dk",), ("valid",)),
}


def load_mlkem_acvp(path: Path = MLKEM_768_FIXTURE, algorithm: str = "ML-KEM-768") -> VectorSuite:
    """Read the ML-KEM ACVP fixture (format of tests/fixtures/ml_kem_768_acvp.json)."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    cases = []
    for group, (operation, ins, outs) in _MLKEM_GROUPS.items():
        for case in data.get(group, []):
            if "testPassed" in case:     # key checks: the answer is a yes/no
                expected = {"valid": b"\x01" if case["testPassed"] else b"\x00"}
            else:
                expected = {name: bytes.fromhex(case[name]) for name in outs}
            reason = case.get("reason", "")
            cases.append(VectorCase(
                group=group,
                tc_id=int(case["tcId"]),
                operation=operation,
                inputs={name: bytes.fromhex(case[name]) for name in ins},
                expected=expected,
                kind="behaviour" if _bad_input(group, case) else "answer",
                note=reason,
            ))
    return VectorSuite(
        algorithm=algorithm,
        source="NIST ACVP internalProjection.json, ML-KEM keyGen + encapDecap (FIPS 203)",
        version=ACVP_VERSION,
        cases=tuple(cases),
        links=tuple(data.get("source", [])),
    )


def _bad_input(group: str, case: dict) -> bool:
    """True when NIST built the case from deliberately broken input."""
    if group == "decapsulation":
        return case.get("reason") != "valid decapsulation"
    return case.get("testPassed") is False
