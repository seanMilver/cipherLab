"""Semantic types used by the checker and the runtime.

These are distinct from :class:`cryptodsl.frontend.ast.TypeExpr`, which is
what the programmer wrote: ``Word`` and ``[32]`` are different type
expressions but the same semantic type ``Seq(32, Bit)``.
"""

from __future__ import annotations

from dataclasses import dataclass


class Type:
    pass


@dataclass(frozen=True)
class BitType(Type):
    def __str__(self) -> str:
        return "Bit"


@dataclass(frozen=True)
class SeqT(Type):
    """A fixed-length sequence. ``SeqT(n, BIT)`` is an n-bit word, written ``[n]``."""

    length: int
    elem: Type

    def __str__(self) -> str:
        return f"[{self.length}]" if self.elem == BIT else f"[{self.length}]{self.elem}"


@dataclass(frozen=True)
class BytesType(Type):
    """A byte string whose length is only known at run time."""

    def __str__(self) -> str:
        return "Bytes"


@dataclass(frozen=True)
class IntegerType(Type):
    """An unbounded integer: decimal literals and loop counters.

    It takes on a fixed width when combined with a word, so in ``x + 1``
    with ``x: [32]`` the ``1`` is a 32-bit value.
    """

    def __str__(self) -> str:
        return "Integer"


@dataclass(frozen=True)
class TupleT(Type):
    """Several values returned together, e.g. ``return ek, dk``.

    Tuples only appear as function results and are unpacked straight away
    with ``let (a, b) = ...``; they cannot be stored or operated on.
    """

    elems: tuple[Type, ...]

    def __str__(self) -> str:
        return "(" + ", ".join(str(elem) for elem in self.elems) + ")"


BIT = BitType()
BYTES = BytesType()
INTEGER = IntegerType()


def word(width: int) -> SeqT:
    return SeqT(width, BIT)


BYTE = word(8)

BUILTIN_TYPES: dict[str, Type] = {
    "Bit": BIT,
    "Bytes": BYTES,
    "Integer": INTEGER,
    "u8": word(8),
    "u16": word(16),
    "u32": word(32),
    "u64": word(64),
    "u128": word(128),
}


def is_word(t: Type) -> bool:
    return isinstance(t, SeqT) and t.elem == BIT


def is_byte_seq(t: Type) -> bool:
    return isinstance(t, SeqT) and t.elem == BYTE


def is_bytes_like(t: Type) -> bool:
    return t == BYTES or is_byte_seq(t)


def is_bitwise(t: Type) -> bool:
    """Types that ``~ & | ^`` accept: Bit, words, and sequences of those (element-wise)."""
    return t == BIT or (isinstance(t, SeqT) and is_bitwise(t.elem))


def is_numeric(t: Type) -> bool:
    return t == INTEGER or is_word(t)


def unify(a: Type, b: Type) -> Type | None:
    """The common type of ``a`` and ``b``, or ``None`` if they are incompatible.

    Only ``Integer`` is flexible: it becomes whatever word type it meets.
    """
    if a == b:
        return a
    if a == INTEGER and is_word(b):
        return b
    if b == INTEGER and is_word(a):
        return a
    if isinstance(a, SeqT) and isinstance(b, SeqT) and a.length == b.length:
        elem = unify(a.elem, b.elem)
        return SeqT(a.length, elem) if elem is not None else None
    return None


def bit_size(t: Type) -> int | None:
    """Number of bits in a value of a fixed-size type, or ``None``."""
    if t == BIT:
        return 1
    if isinstance(t, SeqT):
        inner = bit_size(t.elem)
        return None if inner is None else t.length * inner
    return None
