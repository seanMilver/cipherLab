"""The conformance runner and match report, with a small fake backend (fast, no OpenSSL)."""

import json

import pytest

from cipherlab.backends import AlgorithmSpec, BackendError, BackendInfo, Field, OperationSpec
from cipherlab.conformance import (
    ACVP_VERSION,
    STATUSES,
    VectorCase,
    VectorSuite,
    load_mlkem_acvp,
    run_suite,
)

SECRET_KEY = bytes.fromhex("A1B2C3D4")
TOY = AlgorithmSpec(
    name="TOY", family="TOY", kind="test", standard="none",
    operations={"mix": OperationSpec(
        "mix",
        inputs=(Field("key", 4, secret=True), Field("msg", 4)),
        outputs=(Field("tag", 4, secret=True), Field("echo", 4)),
    )},
)


class ToyBackend:
    """tag = key XOR msg, echo = msg. ``broken`` decides how it misbehaves."""

    spec = TOY
    info = BackendInfo("toy", "1.0", "python")

    def __init__(self, broken: str = ""):
        self.broken = broken

    def run(self, operation, inputs):
        if self.broken == "raise":
            raise BackendError(f"crashed while using key {inputs['key'].hex()}")
        tag = bytes(a ^ b for a, b in zip(inputs["key"], inputs["msg"]))
        echo = inputs["msg"]
        if self.broken == "tag":
            tag = bytes([tag[0] ^ 1]) + tag[1:]
        if self.broken == "echo":
            echo = echo[:2] + b"\xff\xff"
        return {"tag": tag, "echo": echo}


def case(tc_id, msg, kind="answer", operation="mix", group="mix"):
    tag = bytes(a ^ b for a, b in zip(SECRET_KEY, msg))
    return VectorCase(group, tc_id, operation, {"key": SECRET_KEY, "msg": msg},
                      {"tag": tag, "echo": msg}, kind=kind, note="bad input" if kind == "behaviour" else "")


def suite(*cases):
    return VectorSuite("TOY", "hand-made", "v0", tuple(cases))


def test_match_and_behaviour():
    report = run_suite(ToyBackend(), suite(case(1, b"\x00" * 4), case(2, b"\x01" * 4, kind="behaviour")))
    assert [r.status for r in report.results] == ["match", "behaviour passed"]
    assert report.results[1].detail == "bad input"
    assert report.ok


def test_public_difference_says_where():
    report = run_suite(ToyBackend("echo"), suite(case(1, b"\x00\x01\x02\x03")))
    assert report.results[0].status == "failed"
    assert report.results[0].detail == "echo differs from byte 2 (4 vs 4 bytes)"
    assert not report.ok


def test_secret_difference_shows_nothing_secret():
    report = run_suite(ToyBackend("tag"), suite(case(1, b"\x00" * 4)))
    assert report.results[0].detail == "tag differs (secret, not shown)"
    dumped = json.dumps(report.to_dict()) + report.to_text(all_cases=True)
    assert SECRET_KEY.hex() not in dumped.lower()


def test_error_messages_are_scrubbed_of_secret_inputs():
    report = run_suite(ToyBackend("raise"), suite(case(1, b"\x00" * 4)))
    assert report.results[0].status == "failed"
    assert report.results[0].detail == "BackendError: crashed while using key <secret>"


def test_unknown_operation_and_limit_are_not_tested():
    cases = [case(1, b"\x00" * 4), case(2, b"\x00" * 4), case(3, b"\x00" * 4, operation="sign", group="sig")]
    report = run_suite(ToyBackend(), suite(*cases), limit=1)
    assert [r.status for r in report.results] == ["match", "not tested", "not tested"]
    assert report.results[1].detail == "left out (limit 1 per group)"
    assert report.results[2].detail == "no 'sign' operation in the TOY spec yet"
    assert report.counts == {"match": 1, "behaviour passed": 0, "failed": 0, "not tested": 2}
    assert report.ok  # not tested is reported, but is not a failure


def test_suite_must_be_for_the_backends_algorithm():
    with pytest.raises(ValueError, match="suite is for OTHER"):
        run_suite(ToyBackend(), VectorSuite("OTHER", "x", "v0", ()))


def test_report_header_and_collapsed_lines():
    cases = [case(i, b"\x00" * 4, operation="sign", group="sig") for i in (5, 6, 7)]
    report = run_suite(ToyBackend(), suite(*cases))
    text = report.to_text()
    assert "implementation : toy 1.0 (python)" in text
    assert "version        : v0" in text
    assert "sig tc5-tc7 (3)" in text
    assert text.endswith("RESULT: no failures")
    assert list(report.to_dict()["counts"]) == list(STATUSES)


def test_mlkem_fixture_loads():
    s = load_mlkem_acvp()
    assert s.algorithm == "ML-KEM-768" and s.version == ACVP_VERSION
    by_group = {}
    for c in s.cases:
        by_group.setdefault(c.group, []).append(c)
    assert {g: len(cs) for g, cs in by_group.items()} == {
        "keyGen": 25, "encapsulation": 25, "decapsulation": 10,
        "encapsulationKeyCheck": 10, "decapsulationKeyCheck": 10}
    decaps = by_group["decapsulation"]
    assert sum(c.kind == "behaviour" for c in decaps) == 5
    assert all(c.note == "modified ciphertext" for c in decaps if c.kind == "behaviour")
    first = by_group["keyGen"][0]
    assert (first.tc_id, first.operation, set(first.inputs), set(first.expected)) == (26, "keygen", {"d", "z"}, {"ek", "dk"})
    assert len(first.expected["dk"]) == 2400


def test_failure_details_show_public_bytes_around_the_difference():
    result = run_suite(ToyBackend("echo"), suite(case(1, b"\x00\x01\x02\x03"))).results[0]
    assert result.check == "expected output"
    (item,) = result.mismatch
    assert item == {"output": "echo", "secret": False, "expected_length": 4, "actual_length": 4,
                    "first_difference": 2, "offset": 0, "expected": "00010203", "actual": "0001ffff"}


def test_failure_details_of_a_secret_output_give_only_the_position():
    result = run_suite(ToyBackend("tag"), suite(case(1, b"\x00" * 4))).results[0]
    (item,) = result.mismatch
    assert item == {"output": "tag", "secret": True, "expected_length": 4, "actual_length": 4,
                    "first_difference": 0}


def test_behaviour_cases_name_their_check():
    report = run_suite(ToyBackend(), suite(case(1, b"\x01" * 4, kind="behaviour")), limit=0)
    assert report.results[0].check == "behaviour: bad input"
