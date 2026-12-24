"""The algorithms cipherLab knows, each described once in an :class:`AlgorithmEntry`.

``get_algorithm("ML-KEM-768")`` returns the entry; it gives the backends, the reference
vectors and the client-server scenario that the commands use. See :mod:`.registry`.
"""

from .registry import (
    DEFAULT_ALGORITHM,
    AlgorithmEntry,
    algorithm_names,
    get_algorithm,
    make_backend,
    register,
    unregister,
)

__all__ = [
    "DEFAULT_ALGORITHM", "AlgorithmEntry", "algorithm_names", "get_algorithm", "make_backend",
    "register", "unregister",
]
