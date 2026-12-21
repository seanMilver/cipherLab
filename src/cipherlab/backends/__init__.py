"""Uniform interface to algorithm implementations (DSL-compiled or reference libraries).

Concrete backends live in submodules (``dsl``, ``openssl``) and are imported
explicitly, so that a missing optional tool never breaks ``import cipherlab``.
"""

from .base import (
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

__all__ = [
    "AlgorithmBackend",
    "AlgorithmSpec",
    "BackendError",
    "BackendInfo",
    "Field",
    "InvalidInputError",
    "OperationSpec",
    "redact",
    "run_checked",
]
