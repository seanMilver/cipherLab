"""ML-KEM (FIPS 203) described as an :class:`AlgorithmSpec`.

The three operations are the deterministic "internal" functions that NIST's
ACVP vectors exercise: all randomness is an explicit input.

* ``keygen(d, z) -> (ek, dk)``    -- ML-KEM.KeyGen_internal (FIPS 203, Alg. 16)
* ``encaps(ek, m) -> (k, c)``     -- ML-KEM.Encaps_internal (Alg. 17)
* ``decaps(dk, c) -> (k,)``       -- ML-KEM.Decaps_internal (Alg. 18), including
  implicit rejection: a malformed ciphertext yields a pseudo-random k, not an error.

Field names follow NIST's ACVP files (d, z, ek, dk, m, c, k), so vectors map
straight onto operation inputs and outputs. FIPS 203 writes the shared key as K.
"""

from __future__ import annotations

from cipherlab.backends.base import AlgorithmSpec, Field, OperationSpec

__all__ = ["ML_KEM_512", "ML_KEM_768", "ML_KEM_1024", "mlkem_spec"]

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
            ),
            "decaps": OperationSpec(
                "decaps",
                inputs=(Field("dk", dk_len, secret=True), Field("c", c_len)),
                outputs=(Field("k", 32, secret=True),),
            ),
        },
    )


ML_KEM_512 = mlkem_spec("ML-KEM-512")
ML_KEM_768 = mlkem_spec("ML-KEM-768")
ML_KEM_1024 = mlkem_spec("ML-KEM-1024")
