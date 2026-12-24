"""The uniform backend interface shared by tests, measurements and simulation.

Every implementation of an algorithm -- the one compiled from a cipherLab
spec, or a reference implementation such as OpenSSL or liboqs -- is wrapped
as an :class:`AlgorithmBackend`. The conformance runner and the client/server
simulation only talk to this interface, so the same scenario can run against
any implementation, and every result records which one produced it.

Randomness is never drawn inside an operation: values such as ``d``, ``z``
or ``m`` are ordinary inputs, so every run can be reproduced and compared
byte-for-byte with known-answer vectors.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Mapping, Protocol, runtime_checkable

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


class BackendError(Exception):
    """An implementation failed to run an operation (crash, missing tool, bad output)."""


class InvalidInputError(BackendError):
    """Inputs do not match the operation's declared names or lengths."""


@dataclass(frozen=True)
class Field:
    """One named byte-string input or output of an operation.

    ``length`` is the exact size in bytes, or ``None`` for variable-length
    values (for example a message to be hashed or signed). ``secret`` marks
    values that must never appear in reports or logs: private keys, shared
    secrets and randomness.
    """

    name: str
    length: int | None
    secret: bool = False

    def check(self, value: object, where: str) -> None:
        if not isinstance(value, (bytes, bytearray)):
            raise InvalidInputError(f"{where} {self.name!r} must be bytes, got {type(value).__name__}")
        if self.length is not None and len(value) != self.length:
            raise InvalidInputError(
                f"{where} {self.name!r} must be {self.length} bytes, got {len(value)}"
            )


@dataclass(frozen=True)
class OperationSpec:
    """The signature of one operation: ordered inputs and outputs.

    ``input_checks`` lists ``(input name, check operation)`` pairs: the standard says
    that input must pass that check before the operation may use it (FIPS 203 sections
    7.2 and 7.3 for ML-KEM keys). A check operation takes that one input and returns
    one byte, 1 for valid and 0 for invalid. A backend must refuse an input that fails
    its check with :class:`InvalidInputError`, either by running the check operation
    first (the DSL backend) or with a check of its own (OpenSSL, when it loads a key).
    """

    name: str
    inputs: tuple[Field, ...]
    outputs: tuple[Field, ...]
    input_checks: tuple[tuple[str, str], ...] = ()

    def input(self, name: str) -> Field:
        return _by_name(self.inputs, name, f"{self.name} input")

    def output(self, name: str) -> Field:
        return _by_name(self.outputs, name, f"{self.name} output")

    def check_inputs(self, values: Mapping[str, bytes]) -> None:
        _check_names([f.name for f in self.inputs], values, f"{self.name}: input")
        for f in self.inputs:
            f.check(values[f.name], f"{self.name}: input")

    def check_outputs(self, values: Mapping[str, bytes]) -> None:
        """Validate what a backend returned; a mismatch is a backend bug, not bad input."""
        try:
            _check_names([f.name for f in self.outputs], values, f"{self.name}: output")
            for f in self.outputs:
                f.check(values[f.name], f"{self.name}: output")
        except InvalidInputError as exc:
            raise BackendError(str(exc)) from None


@dataclass(frozen=True)
class AlgorithmSpec:
    """An algorithm and parameter set, described independently of any implementation."""

    name: str              # e.g. "ML-KEM-768"
    family: str            # e.g. "ML-KEM"
    kind: str              # "kem", "signature", "hash", ...
    standard: str          # normative source, e.g. "FIPS 203"
    operations: Mapping[str, OperationSpec]

    def __post_init__(self) -> None:
        object.__setattr__(self, "operations", MappingProxyType(dict(self.operations)))
        for op in self.operations.values():
            for name, check in op.input_checks:
                field_ = op.input(name)
                target = self.operations.get(check)
                if target is None:
                    raise ValueError(f"{self.name}: {op.name} input {name!r} needs check {check!r}, "
                                     "which is not an operation")
                if target.inputs != (field_,) or len(target.outputs) != 1 or target.outputs[0].length != 1:
                    raise ValueError(f"{self.name}: check {check!r} must take exactly {op.name}'s "
                                     f"input {name!r} and return one byte")

    def operation(self, name: str) -> OperationSpec:
        try:
            return self.operations[name]
        except KeyError:
            known = ", ".join(self.operations)
            raise InvalidInputError(f"{self.name} has no operation {name!r} (known: {known})") from None


@dataclass(frozen=True)
class BackendInfo:
    """Identifies an implementation; recorded with every test result and measurement."""

    name: str              # e.g. "openssl", "cipherlab-dsl"
    version: str           # implementation / library version
    engine: str            # how it runs, e.g. "openssl-cli", "cipherlab-interpreter"
    details: Mapping[str, str] = field(default_factory=dict)

    def as_dict(self) -> dict[str, object]:
        return {"name": self.name, "version": self.version, "engine": self.engine, **dict(self.details)}


@runtime_checkable
class AlgorithmBackend(Protocol):
    """One implementation of one :class:`AlgorithmSpec`."""

    spec: AlgorithmSpec
    info: BackendInfo

    def run(self, operation: str, inputs: Mapping[str, bytes]) -> dict[str, bytes]:
        """Run ``operation`` and return its outputs by name.

        Implementations call :meth:`OperationSpec.check_inputs` first and
        :meth:`OperationSpec.check_outputs` on what they produce. Use
        :func:`run_checked` to get both checks around any backend.
        """
        ...


def run_checked(backend: AlgorithmBackend, operation: str, inputs: Mapping[str, bytes]) -> dict[str, bytes]:
    """Run an operation with input and output validation, whatever the backend does itself."""
    op = backend.spec.operation(operation)
    op.check_inputs(inputs)
    outputs = backend.run(operation, {k: bytes(v) for k, v in inputs.items()})
    op.check_outputs(outputs)
    return outputs


def redact(op: OperationSpec, values: Mapping[str, bytes], *, outputs: bool = False) -> dict[str, str]:
    """Render values for a report: hex for public fields, only the length for secret ones."""
    fields = op.outputs if outputs else op.inputs
    secret = {f.name for f in fields if f.secret}
    return {
        name: (f"<secret, {len(value)} bytes>" if name in secret else bytes(value).hex())
        for name, value in values.items()
    }


def _by_name(fields: tuple[Field, ...], name: str, what: str) -> Field:
    for f in fields:
        if f.name == name:
            return f
    raise InvalidInputError(f"no {what} named {name!r}")


def _check_names(expected: list[str], values: Mapping[str, bytes], where: str) -> None:
    missing = [n for n in expected if n not in values]
    extra = sorted(set(values) - set(expected))
    problems = []
    if missing:
        problems.append(f"missing {', '.join(missing)}")
    if extra:
        problems.append(f"unexpected {', '.join(extra)}")
    if problems:
        raise InvalidInputError(f"{where}s: {'; '.join(problems)}")
