"""Sean's ML-KEM-768 (examples/ml_kem/ml_kem_768.cdsl) connected through the backend interface.

The full ACVP run of the DSL code is in test_ml_kem_768_vectors.py; here we check
that the interface reaches it correctly and that it agrees with OpenSSL.
"""

import hashlib

import pytest

from cipherlab.algorithms.mlkem import ML_KEM_768
from cipherlab.backends import AlgorithmBackend, run_checked
from cipherlab.backends.dsl import ML_KEM_EXAMPLE, ML_KEM_OPERATIONS, DSLBackend
from cipherlab.backends.openssl import OpenSSLMLKEM, find_openssl
from cipherlab.backends.registry import make_mlkem_backend


@pytest.fixture(scope="module")
def dsl():
    return DSLBackend(ML_KEM_768, ML_KEM_EXAMPLE, ML_KEM_OPERATIONS)


def test_connects_to_the_spec(dsl):
    assert isinstance(dsl, AlgorithmBackend)
    assert dsl.info.details["source"].startswith("ml_kem_768.cdsl sha256:")
    assert {op: dsl.info.details[op] for op in ML_KEM_OPERATIONS} == ML_KEM_OPERATIONS


def test_keygen_acvp_known_answer(dsl):
    # Same case as test_openssl_mlkem.py: ACVP-Server v1.1.0.44, ML-KEM-768 keyGen tcId 26.
    out = run_checked(dsl, "keygen", {
        "d": bytes.fromhex("662F991D44C84D2580DD89393968EC2DDD33B905195C3596EC5293CD714F78CB"),
        "z": bytes.fromhex("C843F5583D31B7593C28859DA3A127764D124352B6A7CC5B87D74FFC22894E05"),
    })
    assert hashlib.sha256(out["ek"]).hexdigest() == "1d36fae0368a910719b0a7f18524d0c4d4bad9f531a6b83d1b61ad2c37e1b165"
    assert hashlib.sha256(out["dk"]).hexdigest() == "c9080ab64d442e821563837d4212f611ee0f7cdeca271e7f9623a4c7dd2c5a6a"


def test_interpreter_is_the_same_program_on_the_other_engine(dsl):
    slow = make_mlkem_backend("interpreter")
    assert slow.info.engine.startswith("cipherlab-interpreter") and dsl.info.engine.startswith("cipherlab-python")
    assert slow.info.version == dsl.info.version
    seeds = {"d": bytes(range(32)), "z": bytes(32)}
    assert run_checked(slow, "keygen", seeds) == run_checked(dsl, "keygen", seeds)


@pytest.mark.skipif(find_openssl() is None, reason="OpenSSL 3.5+ not available")
def test_agrees_with_openssl_including_implicit_rejection(dsl):
    # Differential check (review: "differential comparison"); ACVP stays the judge.
    ref = OpenSSLMLKEM("ML-KEM-768")
    seeds = {"d": bytes(range(32)), "z": bytes(range(32, 64))}
    keys = run_checked(dsl, "keygen", seeds)
    assert keys == run_checked(ref, "keygen", seeds)
    sent = run_checked(dsl, "encaps", {"ek": keys["ek"], "m": bytes([7]) * 32})
    assert sent == run_checked(ref, "encaps", {"ek": keys["ek"], "m": bytes([7]) * 32})
    for c in (sent["c"], bytes([sent["c"][0] ^ 1]) + sent["c"][1:]):
        got = run_checked(dsl, "decaps", {"dk": keys["dk"], "c": c})
        assert got == run_checked(ref, "decaps", {"dk": keys["dk"], "c": c})
