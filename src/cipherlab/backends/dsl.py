"""Backend for implementations written in the cipherLab language.

A ``.cdsl`` file is a module that can hold several ``algorithm`` blocks (for
ML-KEM: ``KeyGen``, ``Encaps``, ``Decaps``, ...). The backend compiles the file
once, when it is created, and maps each operation of an :class:`AlgorithmSpec`
to one algorithm block. The same compiled module is then reused by tests,
measurements and the client/server simulation, so every stage exercises
exactly the same implementation.

On creation the backend checks that every block fits its operation -- input
and output names and sizes -- and names the exact mismatch if it does not.

When the spec says an input must pass a check first (``input_checks``, e.g. the
ML-KEM key checks before Encaps and Decaps), the backend runs that check's block
before the operation and refuses the input if it returns 0.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Mapping

import cipherlab
from cipherlab.compiler.compiler import CheckedAlgorithm, CompileError, compile_source
from cipherlab.compiler.types import BYTES, bit_size
from cipherlab.runtime.compiled import compiled
from cipherlab.runtime.runtime import execute
from cipherlab.runtime.values import ExecutionError

from .base import AlgorithmSpec, BackendError, BackendInfo, Field, InvalidInputError, OperationSpec

__all__ = ["ML_KEM_EXAMPLE", "ML_KEM_OPERATIONS", "DSLBackend", "SpecMismatchError"]

ML_KEM_EXAMPLE = Path(__file__).resolve().parents[3] / "examples" / "ml_kem" / "ml_kem_768.cdsl"
"""Sean's ML-KEM-768 spec, in a source checkout of the repository."""

ML_KEM_OPERATIONS = {"keygen": "KeyGen", "encaps": "Encaps", "decaps": "Decaps",
                     "check_ek": "CheckEncapsKey", "check_dk": "CheckDecapsKey"}
"""Which algorithm block of ``ml_kem_768.cdsl`` implements which ML-KEM operation."""


class SpecMismatchError(BackendError):
    """A DSL program does not fit the operation it is connected to."""


class DSLBackend:
    """An :class:`AlgorithmBackend` whose operations are written in cipherLab."""

    def __init__(
        self,
        spec: AlgorithmSpec,
        source: str | Path,
        operations: Mapping[str, str],
        *,
        version: str = "",
        engine: str = "python",
    ):
        """
        ``source`` is a ``.cdsl`` path (or the source text itself);
        ``operations`` maps operation name -> algorithm block name,
        e.g. ``{"keygen": "KeyGen"}``. ``engine`` is "python" (translated to
        Python functions, fast) or "interpreter" (the slow reference).
        """
        self.spec = spec
        text, self._source_name = _read(source)
        missing = [op for op in spec.operations if op not in operations]
        if missing:
            raise SpecMismatchError(f"no algorithm block given for operation(s): {', '.join(missing)}")
        self._module = compile_source(text)  # ParseError / CompileError propagate with line info
        self._blocks = {op: self._connect(spec.operation(op), name) for op, name in operations.items()}
        self._engine = engine
        if engine == "python":
            compiled(self._module)           # translate now, so the first run is not slower
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        self.info = BackendInfo(
            name="cipherlab-dsl",
            version=version or f"build-{digest[:7]}",
            engine=f"cipherlab-{engine} {cipherlab.__version__}",
            details={
                "source": f"{self._source_name} sha256:{digest[:12]}",
                **{op: block for op, block in operations.items()},
            },
        )

    def run(self, operation: str, inputs: Mapping[str, bytes]) -> dict[str, bytes]:
        op = self.spec.operation(operation)
        op.check_inputs(inputs)
        for name, check in op.input_checks:
            (valid,) = self._execute(self.spec.operation(check), {name: inputs[name]}).values()
            if valid == b"\x00":
                raise InvalidInputError(f"{operation}: input {name!r} failed the {check} check")
            if valid != b"\x01":
                raise BackendError(f"{check}: returned {valid.hex()}, expected 01 or 00")
        return self._execute(op, inputs)

    def _execute(self, op: OperationSpec, inputs: Mapping[str, bytes]) -> dict[str, bytes]:
        try:
            outputs = execute(self._module, dict(inputs), algorithm=self._blocks[op.name], engine=self._engine)
        except ExecutionError as exc:
            raise BackendError(f"{op.name}: runtime error: {exc}") from exc
        op.check_outputs(outputs)
        return outputs

    # -- construction checks (FR-06: say exactly what does not fit) ----------
    def _connect(self, op: OperationSpec, block: str) -> str:
        where = f"{self._source_name}, algorithm {block} for '{op.name}'"
        try:
            algorithm: CheckedAlgorithm = self._module.algorithm(block)
        except CompileError as exc:
            raise SpecMismatchError(f"{self._source_name}: {exc}") from None

        _same_names(where, "input", [f.name for f in op.inputs], list(algorithm.input_types))
        _same_names(where, "output", [f.name for f in op.outputs], [n for n, _ in algorithm.outputs])
        for f in op.inputs:
            _same_size(where, "input", f, algorithm.input_types[f.name])
        for name, t in algorithm.outputs:
            _same_size(where, "output", op.output(name), t)
        return block


def _read(source: str | Path) -> tuple[str, str]:
    if isinstance(source, Path) or (source.endswith(".cdsl") and "\n" not in source):
        path = Path(source)
        return path.read_text(encoding="utf-8"), path.name
    return source, "<inline>"


def _same_names(where: str, what: str, expected: list[str], declared: list[str]) -> None:
    problems = []
    if lack := [n for n in expected if n not in declared]:
        problems.append(f"missing {what}(s) {', '.join(lack)}")
    if extra := [n for n in declared if n not in expected]:
        problems.append(f"unexpected {what}(s) {', '.join(extra)}")
    if problems:
        raise SpecMismatchError(f"{where}: {'; '.join(problems)}")


def _same_size(where: str, what: str, f: Field, t) -> None:
    if t == BYTES or f.length is None:
        return
    bits = bit_size(t)
    if bits is None or bits % 8 or bits // 8 != f.length:
        size = "not a whole number of bytes" if bits is None or bits % 8 else f"{bits // 8} bytes"
        raise SpecMismatchError(f"{where}: {what} {f.name} is {size}, spec says {f.length}")
