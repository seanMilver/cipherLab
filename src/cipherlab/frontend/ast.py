"""Abstract syntax tree for cipherLab.

The AST records what the programmer wrote, nothing more. Semantic types are
not stored on the nodes: the checker builds a separate ``node -> Type`` table.
For that reason nodes use identity equality (``eq=False``), so two
structurally identical nodes in different places (for example the literal
``1`` used once as a byte and once as a 32-bit word) stay distinct keys.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


@dataclass(frozen=True)
class Span:
    """Source position of a node (1-based lines and columns)."""

    line: int
    column: int
    end_line: int
    end_column: int

    def __str__(self) -> str:
        return f"line {self.line}, column {self.column}"


@dataclass(frozen=True, eq=False)
class Node:
    span: Span | None = field(default=None, kw_only=True, repr=False)


# ---------------------------------------------------------------- types ----

@dataclass(frozen=True, eq=False)
class TypeExpr(Node):
    """A type as written in the source; resolved by the checker."""


@dataclass(frozen=True, eq=False)
class NamedType(TypeExpr):
    name: str                       # Bytes, Bit, u32, or a user alias


@dataclass(frozen=True, eq=False)
class SeqType(TypeExpr):
    length: int | str               # a number, or the name of an integer constant
    elem: TypeExpr | None           # None means Bit, so ``[32]`` is a 32-bit word


@dataclass(frozen=True, eq=False)
class TupleType(TypeExpr):
    elems: tuple[TypeExpr, ...]     # only allowed as a function's return type


# ---------------------------------------------------------- expressions ----

class BinOpKind(Enum):
    OR = "|"
    XOR = "^"
    AND = "&"
    CONCAT = "++"
    SHL = "<<"
    SHR = ">>"
    ROTL = "<<<"
    ROTR = ">>>"
    ADD = "+"
    SUB = "-"
    MUL = "*"
    DIV = "/"
    MOD = "%"
    EQ = "=="
    NE = "!="
    LT = "<"
    LE = "<="
    GT = ">"
    GE = ">="


class UnOpKind(Enum):
    NOT = "~"
    NEG = "-"


@dataclass(frozen=True, eq=False)
class Expr(Node):
    pass


@dataclass(frozen=True, eq=False)
class IntLit(Expr):
    value: int
    width: int | None               # 0xFF -> 8, 0b101 -> 3, decimal -> None (from context)


@dataclass(frozen=True, eq=False)
class BytesLit(Expr):
    value: bytes                    # h"deadbeef"


@dataclass(frozen=True, eq=False)
class Var(Expr):
    name: str


@dataclass(frozen=True, eq=False)
class BinOp(Expr):
    op: BinOpKind
    left: Expr
    right: Expr


@dataclass(frozen=True, eq=False)
class UnOp(Expr):
    op: UnOpKind
    operand: Expr


@dataclass(frozen=True, eq=False)
class Call(Expr):
    func: str
    args: tuple[Expr, ...]


@dataclass(frozen=True, eq=False)
class Index(Expr):
    target: Expr
    index: Expr


@dataclass(frozen=True, eq=False)
class Slice(Expr):
    target: Expr
    start: Expr
    end: Expr                       # exclusive


@dataclass(frozen=True, eq=False)
class SliceFrom(Expr):
    """``target[start +: length]``: ``start`` may vary, ``length`` is constant."""

    target: Expr
    start: Expr
    length: Expr


@dataclass(frozen=True, eq=False)
class SeqLit(Expr):
    items: tuple[Expr, ...]


# ----------------------------------------------------------- statements ----

@dataclass(frozen=True, eq=False)
class Stmt(Node):
    pass


@dataclass(frozen=True, eq=False)
class Let(Stmt):
    name: str
    declared_type: TypeExpr | None
    value: Expr


@dataclass(frozen=True, eq=False)
class LetTuple(Stmt):
    """``let (a, b) = f(x)``: unpacks a tuple returned by a function."""

    names: tuple[str, ...]
    value: Expr


@dataclass(frozen=True, eq=False)
class Assign(Stmt):
    target: Expr                    # the checker requires Var or Index
    value: Expr


@dataclass(frozen=True, eq=False)
class For(Stmt):
    var: str
    start: Expr
    end: Expr                       # exclusive
    body: tuple[Stmt, ...]


@dataclass(frozen=True, eq=False)
class While(Stmt):
    """Repeats while ``cond`` holds; the number of iterations is not known at compile time."""

    cond: Expr
    body: tuple[Stmt, ...]


@dataclass(frozen=True, eq=False)
class If(Stmt):
    cond: Expr
    then_body: tuple[Stmt, ...]
    else_body: tuple[Stmt, ...]


@dataclass(frozen=True, eq=False)
class Return(Stmt):
    values: tuple[Expr, ...]        # one value per output (or tuple element)


# --------------------------------------------------------- declarations ----

@dataclass(frozen=True, eq=False)
class Param(Node):
    name: str
    type: TypeExpr


@dataclass(frozen=True, eq=False)
class Meta(Node):
    key: str
    value: str


@dataclass(frozen=True, eq=False)
class IODecl(Node):
    direction: str                  # "input" or "output"
    param: Param


@dataclass(frozen=True, eq=False)
class ConstDecl(Node):
    name: str
    declared_type: TypeExpr | None
    value: Expr


@dataclass(frozen=True, eq=False)
class TypeAlias(Node):
    name: str
    type: TypeExpr


@dataclass(frozen=True, eq=False)
class FnDef(Node):
    name: str
    params: tuple[Param, ...]
    return_type: TypeExpr
    body: tuple[Stmt, ...]


@dataclass(frozen=True, eq=False)
class Algorithm(Node):
    name: str
    metadata: tuple[Meta, ...]
    inputs: tuple[Param, ...]
    outputs: tuple[Param, ...]
    type_aliases: tuple[TypeAlias, ...]
    functions: tuple[FnDef, ...]
    body: tuple[Stmt, ...]

    def meta_value(self, key: str) -> str | None:
        for entry in self.metadata:
            if entry.key == key:
                return entry.value
        return None

    @property
    def kind(self) -> str | None:
        return self.meta_value("kind")

    @property
    def parameter_set(self) -> str | None:
        return self.meta_value("parameter_set")


@dataclass(frozen=True, eq=False)
class Module(Node):
    """A whole source file: constants, type aliases, functions and algorithms in source order.

    Order matters: a constant or function can only use what is defined above it.
    """

    items: tuple[Node, ...]

    @property
    def algorithms(self) -> tuple[Algorithm, ...]:
        return tuple(item for item in self.items if isinstance(item, Algorithm))
