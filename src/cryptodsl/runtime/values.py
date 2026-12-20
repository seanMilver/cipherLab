"""Run-time values and conversions between them and bytes.

Representation of each semantic type:

=================  ==========================================
``Bit``            ``bool``
``[n]`` (word)     :class:`Word` (an int plus its width)
``[k]T``           ``tuple`` of k values of type T
``Bytes``          ``bytes``
``Integer``        ``int``
=================  ==========================================

Bits and words are big-endian: bit 0 of a word is its most significant bit,
and a word is stored as bytes most significant byte first (as in Cryptol).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Union

from cryptodsl.compiler.types import BIT, BYTE, BYTES, INTEGER, SeqT, TupleT, Type, bit_size, is_word


class ExecutionError(ValueError):
    pass


@dataclass(frozen=True)
class Word:
    """An unsigned fixed-width integer. Use :meth:`of` to wrap a value modulo 2**width."""

    value: int
    width: int

    @classmethod
    def of(cls, value: int, width: int) -> Word:
        return cls(value & ((1 << width) - 1), width)

    def __str__(self) -> str:
        digits = max(1, (self.width + 3) // 4)
        return f"0x{self.value:0{digits}x}"


Value = Union[bool, int, Word, bytes, tuple]


def to_bits(value: Value, t: Type) -> int:
    """Pack a value of fixed-size type ``t`` into one integer, first element most significant."""
    if t == BIT:
        return int(bool(value))
    if is_word(t):
        return value.value if isinstance(value, Word) else value & ((1 << t.length) - 1)
    assert isinstance(t, SeqT)
    elem_bits = bit_size(t.elem)
    items = convert(value, t)
    packed = 0
    for item in items:
        packed = (packed << elem_bits) | to_bits(item, t.elem)
    return packed


def from_bits(packed: int, t: Type) -> Value:
    """Inverse of :func:`to_bits`."""
    if t == BIT:
        return bool(packed & 1)
    if is_word(t):
        return Word.of(packed, t.length)
    assert isinstance(t, SeqT)
    elem_bits = bit_size(t.elem)
    mask = (1 << elem_bits) - 1
    return tuple(
        from_bits((packed >> ((t.length - 1 - i) * elem_bits)) & mask, t.elem)
        for i in range(t.length)
    )


def decode(data: bytes, t: Type, what: str = "value") -> Value:
    """Interpret raw bytes as a value of type ``t``."""
    if t == BYTES:
        return data
    size = bit_size(t)
    if size is None or size != len(data) * 8:
        expected = "?" if size is None else size // 8
        raise ExecutionError(f"{what} must be {expected} bytes for type {t}, got {len(data)}")
    return from_bits(int.from_bytes(data, "big"), t)


def encode(value: Value, t: Type) -> bytes:
    """Serialise a value of type ``t`` (``Bytes`` or a whole number of bytes) to bytes."""
    if t == BYTES:
        return bytes(value)
    if isinstance(value, bytes):
        return value
    size = bit_size(t)
    return to_bits(value, t).to_bytes(size // 8, "big")


def convert(value: Value, t: Type) -> Value:
    """Bring a value into the canonical representation of ``t``.

    Used wherever the checker allows an implicit conversion: an ``Integer``
    becoming a word, and ``Bytes`` <-> ``[n][8]``.
    """
    if t == BYTES:
        if isinstance(value, bytes):
            return value
        return bytes(to_bits(item, BYTE) for item in value)
    if t == INTEGER:
        return value
    if isinstance(t, TupleT):
        return tuple(convert(item, elem) for item, elem in zip(value, t.elems))
    if t == BIT:
        return bool(value)
    if is_word(t):
        if isinstance(value, Word):
            return value
        if isinstance(value, int):
            return Word.of(value, t.length)
        return from_bits(to_bits(value, t), t)
    assert isinstance(t, SeqT)
    if isinstance(value, bytes):
        if t.elem != BYTE or len(value) != t.length:
            raise ExecutionError(f"Expected {t.length} bytes for type {t}, got {len(value)}")
        return tuple(Word(byte, 8) for byte in value)
    return tuple(convert(item, t.elem) for item in value)
