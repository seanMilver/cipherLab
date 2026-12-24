"""ML-KEM (FIPS 203) described as an :class:`AlgorithmSpec`.

The operations are the deterministic "internal" functions that NIST's ACVP
vectors exercise: all randomness is an explicit input.

* ``keygen(d, z) -> (ek, dk)``    -- ML-KEM.KeyGen_internal (FIPS 203, Alg. 16)
* ``encaps(ek, m) -> (k, c)``     -- ML-KEM.Encaps_internal (Alg. 17)
* ``decaps(dk, c) -> (k,)``       -- ML-KEM.Decaps_internal (Alg. 18), including
  implicit rejection: a malformed ciphertext yields a pseudo-random k, not an error.
* ``check_ek(ek) -> (valid,)``    -- the encapsulation key check (section 7.2): every
  coefficient of ek is below q. ``valid`` is 1 or 0.
* ``check_dk(dk) -> (valid,)``    -- the decapsulation key check (section 7.3): the
  hash of ek stored inside dk matches that ek.

FIPS 203 requires these checks before Encaps and Decaps, so ``encaps`` and ``decaps``
name them in ``input_checks``: an invalid key is refused, never used.

Field names follow NIST's ACVP files (d, z, ek, dk, m, c, k), so vectors map
straight onto operation inputs and outputs. FIPS 203 writes the shared key as K.

``ENTRIES`` registers ML-KEM-768 with the pipeline: the program in
examples/ml_kem/ml_kem_768.cdsl, NIST's ACVP vectors, OpenSSL as the reference
backend and the key-exchange scenario (see :mod:`cipherlab.algorithms.registry`).
"""

from __future__ import annotations

from pathlib import Path

from cipherlab.algorithms.registry import AlgorithmEntry
from cipherlab.backends.base import AlgorithmSpec, Field, OperationSpec
from cipherlab.simulation.kem import KEM

__all__ = ["ENTRIES", "ML_KEM_512", "ML_KEM_768", "ML_KEM_1024", "ML_KEM_EXAMPLE", "ML_KEM_OPERATIONS", "mlkem_spec"]

ML_KEM_EXAMPLE = Path(__file__).resolve().parents[3] / "examples" / "ml_kem" / "ml_kem_768.cdsl"
"""Sean's ML-KEM-768 spec, in a source checkout of the repository."""

ML_KEM_OPERATIONS = {"keygen": "KeyGen", "encaps": "Encaps", "decaps": "Decaps",
                     "check_ek": "CheckEncapsKey", "check_dk": "CheckDecapsKey"}
"""Which algorithm block of ``ml_kem_768.cdsl`` implements which ML-KEM operation."""

# (ek, dk, c) sizes in bytes, FIPS 203 Table 3.
_SIZES = {
    "ML-KEM-512": (800, 1632, 768),
    "ML-KEM-768": (1184, 2400, 1088),
    "ML-KEM-1024": (1568, 3168, 1568),
}


def mlkem_spec(name: str) -> AlgorithmSpec:
    ek_len, dk_len, c_len = _SIZES[name]
    seed = 32
    return AlgorithmSpec(
        name=name,
        family="ML-KEM",
        kind="kem",
        standard="FIPS 203",
        operations={
            "keygen": OperationSpec(
                "keygen",
                inputs=(Field("d", seed, secret=True), Field("z", seed, secret=True)),
                outputs=(Field("ek", ek_len), Field("dk", dk_len, secret=True)),
            ),
            "encaps": OperationSpec(
                "encaps",
                inputs=(Field("ek", ek_len), Field("m", seed, secret=True)),
                outputs=(Field("k", 32, secret=True), Field("c", c_len)),
                input_checks=(("ek", "check_ek"),),
            ),
            "decaps": OperationSpec(
                "decaps",
                inputs=(Field("dk", dk_len, secret=True), Field("c", c_len)),
                outputs=(Field("k", 32, secret=True),),
                input_checks=(("dk", "check_dk"),),
            ),
            "check_ek": OperationSpec(
                "check_ek",
                inputs=(Field("ek", ek_len),),
                outputs=(Field("valid", 1),),
            ),
            "check_dk": OperationSpec(
                "check_dk",
                inputs=(Field("dk", dk_len, secret=True),),
                outputs=(Field("valid", 1),),
            ),
        },
    )


ML_KEM_512 = mlkem_spec("ML-KEM-512")
ML_KEM_768 = mlkem_spec("ML-KEM-768")
ML_KEM_1024 = mlkem_spec("ML-KEM-1024")


def _openssl_768():
    from cipherlab.backends.openssl import OpenSSLMLKEM
    return OpenSSLMLKEM("ML-KEM-768")


def _acvp_768(path: Path | None = None):
    from cipherlab.conformance.vectors import MLKEM_768_FIXTURE, load_mlkem_acvp
    return load_mlkem_acvp(path or MLKEM_768_FIXTURE, "ML-KEM-768")


ENTRIES = (
    AlgorithmEntry(
        spec=ML_KEM_768,
        source=ML_KEM_EXAMPLE,
        blocks=ML_KEM_OPERATIONS,
        vectors=_acvp_768,
        references={"openssl": _openssl_768},
        scenario=KEM,
    ),
)
