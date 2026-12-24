"""The uniform backend interface: field checks, validation and redaction."""

import pytest

from cipherlab.algorithms.mlkem import ML_KEM_512, ML_KEM_768, ML_KEM_1024
from cipherlab.backends import (
    AlgorithmBackend,
    AlgorithmSpec,
    BackendError,
    BackendInfo,
    Field,
    InvalidInputError,
    OperationSpec,
    redact,
    run_checked,
)


def test_mlkem_768_sizes_match_fips_203():
    ops = ML_KEM_768.operations
    assert [(f.name, f.length) for f in ops["keygen"].inputs] == [("d", 32), ("z", 32)]
    assert [(f.name, f.length) for f in ops["keygen"].outputs] == [("ek", 1184), ("dk", 2400)]
    assert [(f.name, f.length) for f in ops["encaps"].outputs] == [("k", 32), ("c", 1088)]
    assert [(f.name, f.length) for f in ops["decaps"].inputs] == [("dk", 2400), ("c", 1088)]


@pytest.mark.parametrize("spec, ek, dk, c", [
    (ML_KEM_512, 800, 1632, 768),
    (ML_KEM_1024, 1568, 3168, 1568),
])
def test_other_parameter_sets(spec, ek, dk, c):
    assert spec.operation("keygen").output("ek").length == ek
    assert spec.operation("keygen").output("dk").length == dk
    assert spec.operation("encaps").output("c").length == c


def test_scenario_messages_connect():
    # FR-06: the ciphertext encaps produces is exactly what decaps consumes.
    ops = ML_KEM_768.operations
    assert ops["encaps"].output("c") == ops["decaps"].input("c")
    assert ops["keygen"].output("ek") == ops["encaps"].input("ek")


def test_secret_fields_are_marked():
    secret = {(op.name, f.name) for op in ML_KEM_768.operations.values()
              for f in (*op.inputs, *op.outputs) if f.secret}
    assert secret == {("keygen", "d"), ("keygen", "z"), ("keygen", "dk"),
                      ("encaps", "m"), ("encaps", "k"), ("decaps", "dk"), ("decaps", "k"),
                      ("check_dk", "dk")}


def test_mlkem_keys_must_pass_the_fips_203_checks():
    # Sections 7.2 and 7.3: Encaps and Decaps may only use keys that pass the input checks.
    ops = ML_KEM_768.operations
    assert ops["encaps"].input_checks == (("ek", "check_ek"),)
    assert ops["decaps"].input_checks == (("dk", "check_dk"),)
    assert ops["check_ek"].inputs == (ops["encaps"].input("ek"),)
    assert ops["check_dk"].inputs == (ops["decaps"].input("dk"),)
    assert [(f.name, f.length) for f in ops["check_ek"].outputs] == [("valid", 1)]


def _checked_spec(check: OperationSpec | None):
    use = OperationSpec("use", (Field("key", 4), Field("m", 2)), (Field("out", 2),), input_checks=(("key", "check"),))
    return AlgorithmSpec("T", "t", "t", "-", {"use": use, **({"check": check} if check else {})})


@pytest.mark.parametrize("check, message", [
    (None, "needs check 'check', which is not an operation"),
    (OperationSpec("check", (Field("key", 5),), (Field("valid", 1),)), "must take exactly use's input 'key'"),
    (OperationSpec("check", (Field("key", 4), Field("m", 2)), (Field("valid", 1),)), "must take exactly"),
    (OperationSpec("check", (Field("key", 4),), (Field("valid", 2),)), "return one byte"),
])
def test_a_check_must_fit_the_input_it_checks(check, message):
    with pytest.raises(ValueError, match=message):
        _checked_spec(check)


@pytest.mark.parametrize("inputs, message", [
    ({"d": bytes(32)}, "missing z"),
    ({"d": bytes(32), "z": bytes(32), "x": b""}, "unexpected x"),
    ({"d": bytes(31), "z": bytes(32)}, "'d' must be 32 bytes, got 31"),
    ({"d": "00" * 32, "z": bytes(32)}, "'d' must be bytes"),
])
def test_invalid_inputs_are_rejected(inputs, message):
    with pytest.raises(InvalidInputError, match=message):
        ML_KEM_768.operation("keygen").check_inputs(inputs)


def test_unknown_operation():
    with pytest.raises(InvalidInputError, match="no operation 'sign'"):
        ML_KEM_768.operation("sign")


def test_bad_backend_output_is_a_backend_error_not_bad_input():
    with pytest.raises(BackendError) as info:
        ML_KEM_768.operation("decaps").check_outputs({"k": bytes(31)})
    assert not isinstance(info.value, InvalidInputError)


def test_redact_hides_secrets_and_shows_public_values():
    op = ML_KEM_768.operation("encaps")
    shown = redact(op, {"k": b"\x11" * 32, "c": b"\xab\xcd"}, outputs=True)
    assert shown == {"k": "<secret, 32 bytes>", "c": "abcd"}
    assert "11" * 4 not in str(shown)


class _FakeKEM:
    """Stands in for a real implementation; returns fixed outputs."""

    spec = ML_KEM_768
    info = BackendInfo("fake", "0", "python")

    def __init__(self, k_len=32):
        self.k_len = k_len
        self.calls = []

    def run(self, operation, inputs):
        self.calls.append((operation, inputs))
        return {"k": bytes(self.k_len)}


def test_fake_backend_satisfies_protocol():
    assert isinstance(_FakeKEM(), AlgorithmBackend)


def test_run_checked_validates_both_sides():
    good = _FakeKEM()
    assert run_checked(good, "decaps", {"dk": bytes(2400), "c": bytearray(1088)}) == {"k": bytes(32)}
    assert isinstance(good.calls[0][1]["c"], bytes)  # bytearray normalised before the backend sees it
    with pytest.raises(InvalidInputError):
        run_checked(good, "decaps", {"dk": bytes(2400), "c": bytes(1087)})
    assert len(good.calls) == 1  # rejected before reaching the backend
    with pytest.raises(BackendError, match="must be 32 bytes, got 16"):
        run_checked(_FakeKEM(k_len=16), "decaps", {"dk": bytes(2400), "c": bytes(1088)})


def test_backend_info_is_recordable():
    info = BackendInfo("openssl", "3.5.9", "openssl-cli", {"binary": "x"})
    assert info.as_dict() == {"name": "openssl", "version": "3.5.9", "engine": "openssl-cli", "binary": "x"}
