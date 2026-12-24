"""DSL backend: connects the algorithm blocks of a compiled .cdsl module to an AlgorithmSpec."""

from pathlib import Path

import pytest

from cipherlab.backends import (AlgorithmBackend, AlgorithmSpec, BackendError, Field, InvalidInputError,
                                OperationSpec, run_checked)
from cipherlab.backends.dsl import DSLBackend, SpecMismatchError

SHA3_EXAMPLE = Path(__file__).parents[2] / "examples" / "hello_crypto" / "sha3_digest.cdsl"

SHA3_256 = AlgorithmSpec(
    name="SHA3-256", family="SHA-3", kind="hash", standard="FIPS 202",
    operations={"digest": OperationSpec("digest", (Field("message", None),), (Field("digest", 32),))},
)

# Two blocks in one module, one of them with two outputs.
MODULE = """
algorithm Split {
  kind = "test"
  parameter_set = "t"
  input x: [4][8]
  output hi: [2][8]
  output lo: [2][8]
  return x[2 .. 4], x[0 .. 2]
}

algorithm Same {
  kind = "test"
  parameter_set = "t"
  input x: [4][8]
  output y: [4][8]
  return x
}
"""

PAIR = AlgorithmSpec(
    name="Pair", family="test", kind="test", standard="-",
    operations={
        "split": OperationSpec("split", (Field("x", 4),), (Field("hi", 2), Field("lo", 2))),
        "same": OperationSpec("same", (Field("x", 4),), (Field("y", 4),)),
    },
)
BLOCKS = {"split": "Split", "same": "Same"}


def _one_op(inputs, outputs):
    return AlgorithmSpec("P", "t", "t", "-", {"split": OperationSpec("split", inputs, outputs)})


def test_runs_the_sha3_example_through_the_interface():
    backend = DSLBackend(SHA3_256, SHA3_EXAMPLE, {"digest": "Sha3Digest"})
    assert isinstance(backend, AlgorithmBackend)
    out = run_checked(backend, "digest", {"message": b"abc"})
    assert out["digest"].hex() == "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"


def test_info_identifies_the_build():
    backend = DSLBackend(SHA3_256, SHA3_EXAMPLE, {"digest": "Sha3Digest"})
    assert backend.info.name == "cipherlab-dsl"
    assert backend.info.version.startswith("build-")
    assert backend.info.details["source"].startswith("sha3_digest.cdsl sha256:")
    assert backend.info.details["digest"] == "Sha3Digest"
    # Same source -> same build id, so results can be traced to an exact spec version.
    assert DSLBackend(SHA3_256, SHA3_EXAMPLE, {"digest": "Sha3Digest"}).info.version == backend.info.version


def test_one_module_several_operations_several_outputs():
    backend = DSLBackend(PAIR, MODULE, BLOCKS)
    assert backend.run("split", {"x": bytes([1, 2, 3, 4])}) == {"hi": b"\x03\x04", "lo": b"\x01\x02"}
    assert backend.run("same", {"x": bytes([1, 2, 3, 4])}) == {"y": bytes([1, 2, 3, 4])}


def test_missing_block_for_an_operation():
    with pytest.raises(SpecMismatchError, match="no algorithm block given for operation\\(s\\): same"):
        DSLBackend(PAIR, MODULE, {"split": "Split"})


def test_unknown_block_name_lists_the_available_ones():
    with pytest.raises(SpecMismatchError, match="No algorithm named 'Splitt'; choose one of: Split, Same"):
        DSLBackend(PAIR, MODULE, {"split": "Splitt", "same": "Same"})


def test_input_name_mismatch_names_the_missing_parameter():
    spec = _one_op((Field("state", 4),), (Field("hi", 2), Field("lo", 2)))
    with pytest.raises(SpecMismatchError, match="missing input\\(s\\) state; unexpected input\\(s\\) x"):
        DSLBackend(spec, MODULE, {"split": "Split"})


def test_output_name_mismatch():
    spec = _one_op((Field("x", 4),), (Field("hi", 2), Field("low", 2)))
    with pytest.raises(SpecMismatchError, match="missing output\\(s\\) low; unexpected output\\(s\\) lo"):
        DSLBackend(spec, MODULE, {"split": "Split"})


def test_input_size_mismatch():
    spec = _one_op((Field("x", 8),), (Field("hi", 2), Field("lo", 2)))
    with pytest.raises(SpecMismatchError, match="input x is 4 bytes, spec says 8"):
        DSLBackend(spec, MODULE, {"split": "Split"})


def test_output_size_mismatch():
    spec = _one_op((Field("x", 4),), (Field("hi", 2), Field("lo", 3)))
    with pytest.raises(SpecMismatchError, match="output lo is 2 bytes, spec says 3"):
        DSLBackend(spec, MODULE, {"split": "Split"})


# "use" may only take a key whose first byte is 0; "check" says whether it is.
CHECKED = """
algorithm Check {
  kind = "test"
  parameter_set = "t"
  input key: [4][8]
  output valid: [8]
  let ok: [8] = 1
  if key[0] != 0 { ok = 0 }
  if key[1] == 9 { ok = 2 }
  return ok
}

algorithm Use {
  kind = "test"
  parameter_set = "t"
  input key: [4][8]
  output out: [4][8]
  return key
}
"""


@pytest.fixture
def checked():
    use = OperationSpec("use", (Field("key", 4),), (Field("out", 4),), input_checks=(("key", "check"),))
    check = OperationSpec("check", (Field("key", 4),), (Field("valid", 1),))
    spec = AlgorithmSpec("T", "t", "t", "-", {"use": use, "check": check})
    return DSLBackend(spec, CHECKED, {"use": "Use", "check": "Check"})


def test_input_that_passes_its_check_is_used(checked):
    assert run_checked(checked, "use", {"key": bytes([0, 1, 2, 3])}) == {"out": bytes([0, 1, 2, 3])}
    assert run_checked(checked, "check", {"key": bytes([5, 1, 2, 3])}) == {"valid": b"\x00"}


def test_input_that_fails_its_check_is_refused(checked):
    with pytest.raises(InvalidInputError, match="use: input 'key' failed the check check"):
        run_checked(checked, "use", {"key": bytes([5, 1, 2, 3])})


def test_a_check_that_answers_neither_0_nor_1_is_a_backend_bug(checked):
    with pytest.raises(BackendError, match="check: returned 02, expected 01 or 00") as caught:
        run_checked(checked, "use", {"key": bytes([0, 9, 2, 3])})
    assert not isinstance(caught.value, InvalidInputError)
