"""Build a backend by name, so commands and separate processes can choose one with a string."""

from __future__ import annotations

from pathlib import Path

from cipherlab.backends.base import AlgorithmBackend

__all__ = ["MLKEM_BACKENDS", "make_mlkem_backend"]

MLKEM_BACKENDS = ("dsl", "openssl")


def make_mlkem_backend(name: str, source: Path | None = None) -> AlgorithmBackend:
    """ML-KEM-768 implemented by ``name``: "dsl" (Sean's .cdsl program) or "openssl"."""
    if name == "openssl":
        from cipherlab.backends.openssl import OpenSSLMLKEM
        return OpenSSLMLKEM("ML-KEM-768")
    if name == "dsl":
        from cipherlab.algorithms.mlkem import ML_KEM_768
        from cipherlab.backends.dsl import ML_KEM_EXAMPLE, ML_KEM_OPERATIONS, DSLBackend
        return DSLBackend(ML_KEM_768, source or ML_KEM_EXAMPLE, ML_KEM_OPERATIONS)
    raise ValueError(f"unknown backend {name!r}; choose one of: {', '.join(MLKEM_BACKENDS)}")
