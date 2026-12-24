"""The algorithms cipherLab can test and measure, each described once.

An :class:`AlgorithmEntry` holds everything the pipeline needs to know about one algorithm:

* ``spec``       -- its operations, with sizes and secret fields (an :class:`AlgorithmSpec`)
* ``source``     -- the .cdsl program, and ``blocks``: which algorithm block runs which operation
* ``vectors``    -- reads the reference test cases (``cipherlab conformance``, the demo)
* ``references`` -- other implementations by backend name, for example ``{"openssl": ...}``
* ``scenario``   -- what one client-server trial is (``simulate``, ``netem``, the demo)

Every command finds the algorithm here by name (``--algorithm ML-KEM-768``) and asks the
entry for a backend, the vectors or the scenario. Adding an algorithm therefore means
writing one entry and listing its module in :data:`BUILT_IN`; no command has to change
(see docs/adding-an-algorithm.md).

The backends "dsl" (the program translated to Python) and "interpreter" (the same program
on the reference interpreter) exist for every entry; ``references`` adds the others.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from importlib import import_module
from pathlib import Path
from typing import TYPE_CHECKING, Callable, Mapping

from cipherlab.backends.base import AlgorithmBackend, AlgorithmSpec

if TYPE_CHECKING:
    from cipherlab.conformance.vectors import VectorSuite
    from cipherlab.simulation.scenario import Scenario

__all__ = [
    "BUILT_IN", "DEFAULT_ALGORITHM", "DSL_BACKENDS", "AlgorithmEntry",
    "algorithm_names", "get_algorithm", "make_backend", "register", "unregister",
]

DEFAULT_ALGORITHM = "ML-KEM-768"

DSL_BACKENDS = {"dsl": "python", "interpreter": "interpreter"}
"""Backend name -> engine, for the backends that run the entry's own .cdsl program."""

BUILT_IN = ("cipherlab.algorithms.mlkem",)
"""Modules that define built-in entries in a tuple named ``ENTRIES``. A new algorithm adds its module here."""


@dataclass(frozen=True)
class AlgorithmEntry:
    spec: AlgorithmSpec
    source: Path
    blocks: Mapping[str, str]
    vectors: Callable[..., "VectorSuite"] | None = None
    references: Mapping[str, Callable[[], AlgorithmBackend]] = field(default_factory=dict)
    scenario: "Scenario | None" = None

    def __post_init__(self) -> None:
        if clash := sorted(set(self.references) & set(DSL_BACKENDS)):
            raise ValueError(f"{self.name}: reference backend(s) {', '.join(clash)} would hide the DSL backends")
        if self.scenario is not None:
            self.scenario.check(self.spec)       # names what the spec lacks, if anything

    @property
    def name(self) -> str:
        return self.spec.name

    @property
    def backends(self) -> tuple[str, ...]:
        return (*DSL_BACKENDS, *self.references)

    def check_backend(self, name: str) -> None:
        if name not in self.backends:
            raise ValueError(f"unknown backend {name!r} for {self.name}; choose one of: {', '.join(self.backends)}")

    def backend(self, name: str = "dsl", source: Path | None = None) -> AlgorithmBackend:
        """An implementation of this algorithm. ``source`` replaces the .cdsl program (DSL backends only)."""
        self.check_backend(name)
        if name in DSL_BACKENDS:
            from cipherlab.backends.dsl import DSLBackend
            return DSLBackend(self.spec, source or self.source, self.blocks, engine=DSL_BACKENDS[name])
        if source is not None:
            raise ValueError(f"a DSL source file is only used by the backends {', '.join(DSL_BACKENDS)}, not {name}")
        return self.references[name]()

    def load_vectors(self, path: Path | None = None) -> "VectorSuite":
        """The reference test cases, from the entry's own file or from ``path``."""
        if self.vectors is None:
            raise ValueError(f"{self.name} has no reference vectors registered")
        return self.vectors(path) if path else self.vectors()

    def require_scenario(self) -> "Scenario":
        if self.scenario is None:
            raise ValueError(f"{self.name} has no client-server scenario registered")
        return self.scenario


_REGISTRY: dict[str, AlgorithmEntry] = {}
_loaded = False


def _load_built_in() -> None:
    global _loaded
    if _loaded:
        return
    _loaded = True
    for module in BUILT_IN:
        for entry in import_module(module).ENTRIES:
            _REGISTRY.setdefault(entry.name, entry)


def register(entry: AlgorithmEntry) -> AlgorithmEntry:
    """Make ``entry`` available to every command by its name."""
    _load_built_in()
    if entry.name in _REGISTRY:
        raise ValueError(f"an algorithm named {entry.name!r} is already registered")
    _REGISTRY[entry.name] = entry
    return entry


def unregister(name: str) -> None:
    _REGISTRY.pop(name, None)


def algorithm_names() -> tuple[str, ...]:
    _load_built_in()
    return tuple(_REGISTRY)


def get_algorithm(name: str = DEFAULT_ALGORITHM) -> AlgorithmEntry:
    """The entry called ``name`` (case does not matter: ml-kem-768 works too)."""
    _load_built_in()
    for known, entry in _REGISTRY.items():
        if known.lower() == name.lower():
            return entry
    raise ValueError(f"unknown algorithm {name!r}; choose one of: {', '.join(_REGISTRY)}")


def make_backend(algorithm: str = DEFAULT_ALGORITHM, backend: str = "dsl",
                 source: Path | None = None) -> AlgorithmBackend:
    """Shortcut for ``get_algorithm(algorithm).backend(backend, source)``."""
    return get_algorithm(algorithm).backend(backend, source)
