"""OpenSSL reference backend for ML-KEM-768 (skipped if OpenSSL >= 3.5 is absent)."""

import hashlib

import pytest

from cipherlab.backends import AlgorithmBackend, InvalidInputError, run_checked
from cipherlab.backends.openssl import OpenSSLMLKEM, find_openssl

pytestmark = pytest.mark.skipif(find_openssl() is None, reason="OpenSSL 3.5+ not available")


@pytest.fixture(scope="module")
def kem():
    return OpenSSLMLKEM("ML-KEM-768")


def test_is_a_backend(kem):
    assert isinstance(kem, AlgorithmBackend)
    assert kem.info.name == "openssl"
    assert tuple(map(int, kem.info.version.split("."))) >= (3, 5)


def test_keygen_acvp_known_answer(kem):
    # ACVP-Server v1.1.0.44, ML-KEM-keyGen-FIPS203, tgId 2 (ML-KEM-768), tcId 26.
    # ek/dk compared by SHA-256 to keep the file short; the full vector suite comes with the ACVP loader.
    out = run_checked(kem, "keygen", {
        "d": bytes.fromhex("662F991D44C84D2580DD89393968EC2DDD33B905195C3596EC5293CD714F78CB"),
        "z": bytes.fromhex("C843F5583D31B7593C28859DA3A127764D124352B6A7CC5B87D74FFC22894E05"),
    })
    assert hashlib.sha256(out["ek"]).hexdigest() == "1d36fae0368a910719b0a7f18524d0c4d4bad9f531a6b83d1b61ad2c37e1b165"
    assert hashlib.sha256(out["dk"]).hexdigest() == "c9080ab64d442e821563837d4212f611ee0f7cdeca271e7f9623a4c7dd2c5a6a"


def test_round_trip_and_determinism(kem):
    keys = run_checked(kem, "keygen", {"d": bytes(32), "z": bytes([1]) * 32})
    sent = run_checked(kem, "encaps", {"ek": keys["ek"], "m": bytes([2]) * 32})
    again = run_checked(kem, "encaps", {"ek": keys["ek"], "m": bytes([2]) * 32})
    assert sent == again  # fixed randomness -> identical output
    got = run_checked(kem, "decaps", {"dk": keys["dk"], "c": sent["c"]})
    assert got["k"] == sent["k"]


def test_implicit_rejection(kem):
    keys = run_checked(kem, "keygen", {"d": bytes(32), "z": bytes([1]) * 32})
    sent = run_checked(kem, "encaps", {"ek": keys["ek"], "m": bytes([2]) * 32})
    tampered = bytes([sent["c"][0] ^ 1]) + sent["c"][1:]
    got = run_checked(kem, "decaps", {"dk": keys["dk"], "c": tampered})  # no error ...
    assert got["k"] != sent["k"]  # ... but a different, pseudo-random key


def test_encapsulation_key_with_out_of_range_coefficient_is_rejected(kem):
    keys = run_checked(kem, "keygen", {"d": bytes(32), "z": bytes(32)})
    bad = bytearray(keys["ek"])
    bad[0], bad[1] = 0xFF, bad[1] | 0x0F  # first coefficient = 4095 >= q = 3329 (FIPS 203 modulus check)
    with pytest.raises(InvalidInputError):
        run_checked(kem, "encaps", {"ek": bytes(bad), "m": bytes(32)})
