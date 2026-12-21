"""Runs the Python code that :mod:`cipherlab.compiler.pygen` generates.

The names in ``_SUPPORT`` are the only ones the generated code can use besides Python's
own built-ins. Errors have the same wording as in the interpreter.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping

from cipherlab.compiler.checker import CheckedAlgorithm, CheckedModule
from cipherlab.compiler.pygen import generate_python
from cipherlab.compiler.types import BIT, BYTE, BYTES, INTEGER, SeqT, Type, bit_size, is_word

from .values import ExecutionError

__all__ = ["CompiledModule", "compiled"]


# ------------------------------------------------- used by generated code --

def bad_index(i: int, length: int):
    raise ExecutionError(f"Index {i} is out of range for a sequence of length {length}")


def bad_slice(start: int, count: int, length: int):
    raise ExecutionError(f"Slice [{start} .. {start + count}] is out of range for a sequence of length {length}")


def division_by_zero():
    raise ExecutionError("Division by zero")


def get_byte(data: bytes, i: int) -> int:
    return data[i] if 0 <= i < len(data) else bad_index(i, len(data))


def set_byte(data: bytes, i: int, value: int) -> bytes:
    if not 0 <= i < len(data):
        bad_index(i, len(data))
    return data[:i] + bytes([value]) + data[i + 1:]


def take_bytes(data: bytes, start: int, count: int) -> list[int]:
    if start < 0 or start + count > len(data):
        bad_slice(start, count, len(data))
    return list(data[start:start + count])


def fixed_bytes(data: bytes, length: int, type_name: str) -> list[int]:
    if len(data) != length:
        raise ExecutionError(f"Expected {length} bytes for type {type_name}, got {len(data)}")
    return list(data)


def _shift_amount(amount: int) -> int:
    if amount < 0:
        raise ExecutionError(f"Shift amount must not be negative, got {amount}")
    return amount


def shift_left(word: int, amount: int, width: int) -> int:
    return (word << amount) & ((1 << width) - 1) if _shift_amount(amount) < width else 0


def shift_right(word: int, amount: int) -> int:
    return word >> _shift_amount(amount)


def rotate_left(word: int, amount: int, width: int) -> int:
    amount = _shift_amount(amount) % width
    return ((word << amount) | (word >> (width - amount))) & ((1 << width) - 1)


def rotate_right(word: int, amount: int, width: int) -> int:
    return rotate_left(word, width - _shift_amount(amount) % width, width)


def reverse_bits(word: int, width: int) -> int:
    return int(format(word, f"0{width}b")[::-1], 2)


def join_words(words: list[int], width: int, little: bool) -> int:
    """One long word; ``little`` makes the first word the least significant."""
    joined = 0
    for word in reversed(words) if little else words:
        joined = joined << width | word
    return joined


def split_word(word: int, count: int, width: int, little: bool) -> list[int]:
    top = (1 << width) - 1
    shifts = range(0, count * width, width) if little else range((count - 1) * width, -1, -width)
    return [word >> shift & top for shift in shifts]


# --------------------------------------------------------- inputs, outputs --

def decode(data: bytes, t: Type, what: str):
    """Raw bytes as a value of type ``t``, in the generated code's representation."""
    if t == BYTES:
        return data
    size = bit_size(t)
    if size != len(data) * 8:
        raise ExecutionError(f"{what} must be {size // 8} bytes for type {t}, got {len(data)}")
    return _decode(data, t)


def _decode(data: bytes, t: SeqT):
    if t.elem == BYTE:
        return list(data)
    if is_word(t):
        return int.from_bytes(data, "big")
    size = bit_size(t.elem)
    if size % 8 == 0:
        return [_decode(data[i:i + size // 8], t.elem) for i in range(0, len(data), size // 8)]
    return _from_bits(int.from_bytes(data, "big"), t)


def _from_bits(bits: int, t: Type):
    if t == BIT or is_word(t):
        return bits
    size = bit_size(t.elem)
    return [_from_bits(part, t.elem) for part in split_word(bits, t.length, size, False)]


def encode(value, t: Type) -> bytes:
    if t == BYTES:
        return value
    if t.elem == BYTE:
        return bytes(value)
    if is_word(t):
        return value.to_bytes(t.length // 8, "big")
    if bit_size(t.elem) % 8 == 0:
        return b"".join([encode(item, t.elem) for item in value])
    return _to_bits(value, t).to_bytes(bit_size(t) // 8, "big")


def _to_bits(value, t: Type) -> int:
    if t == BIT or is_word(t):
        return int(value)
    return join_words([_to_bits(item, t.elem) for item in value], bit_size(t.elem), False)


_SUPPORT = {f.__name__: f for f in (
    bad_index, bad_slice, division_by_zero, get_byte, set_byte, take_bytes, fixed_bytes, shift_left, shift_right,
    rotate_left, rotate_right, reverse_bits, join_words, split_word, decode,
)} | {"BIT": BIT, "BYTES": BYTES, "INTEGER": INTEGER, "SeqT": SeqT}


# ----------------------------------------------------------------- running --

class CompiledModule:
    """A module translated to Python functions, ready to run any number of times."""

    def __init__(self, module: CheckedModule):
        self.source = generate_python(module).source
        namespace = dict(_SUPPORT)
        exec(compile(self.source, "<cipherlab generated code>", "exec"), namespace)
        self._build = namespace["build"]
        self._primitives: dict[str, Callable] | None = None
        self._algorithms: dict[str, Callable] = {}

    def run(self, target: CheckedAlgorithm, inputs: Mapping[str, bytes],
            primitives: dict[str, Callable], call_primitive: Callable) -> dict[str, bytes]:
        """Run one algorithm; ``inputs`` already has the right names."""
        values = [decode(inputs[name], t, f"Input {name!r}") for name, t in target.input_types.items()]
        if self._primitives != primitives:
            # Module constants may call primitives, so they are computed again for new ones.
            self._algorithms = self._build(lambda name, length, *args: call_primitive(primitives, name, length, args))
            self._primitives = dict(primitives)
        result = self._algorithms[target.name](*values)
        results = (result,) if len(target.outputs) == 1 else result
        return {name: encode(value, t) for (name, t), value in zip(target.outputs, results)}


def compiled(module: CheckedModule) -> CompiledModule:
    """The translation of ``module``, made the first time it is needed."""
    if "compiled" not in module.cache:
        module.cache["compiled"] = CompiledModule(module)
    return module.cache["compiled"]
