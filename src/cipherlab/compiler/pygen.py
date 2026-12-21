"""Translates a checked cipherLab module to Python source code.

The interpreter looks up the type of every node each time it runs. Here the types
are used once, while translating, so the generated code works on plain Python values:

=================  ==============================
``Bit``            ``bool`` (or 0 / 1)
``[n]`` (word)     ``int`` in 0 .. 2**n - 1
``[k]T``           ``list`` of k values
``Bytes``          ``bytes``
``Integer``        ``int``
=================  ==============================

Two things keep the code short without changing what a program means:

* **Ranges.** Every number carries the range it can have. A mask (``& 0xffffffff``) or
  an index check is left out only when the range proves that it is not needed. Sums and
  products of words are masked once at the end, because ``+ - *`` agree modulo 2**n.
* **Copies.** In cipherLab ``let b = a`` copies. Lists are changed in place only through
  variables that own them, so a list is copied when it could be reached from two names
  and one of them is changed with ``x[i] = ...``.

``cipherlab.runtime.compiled`` runs the result; the interpreter stays the reference that
the tests compare it with.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace

from cipherlab.frontend.ast import (
    Algorithm, Assign, BinOp, BinOpKind, BytesLit, Call, ConstDecl, Expr, FnDef, For, If, Index, IntLit, Let,
    LetTuple, Return, SeqLit, Slice, SliceFrom, Stmt, UnOp, UnOpKind, Var, While,
)

from .checker import CheckedModule
from .types import BIT, BYTE, BYTES, INTEGER, SeqT, TupleT, Type, is_byte_seq, is_bytes_like, is_word, unify

__all__ = ["GeneratedCode", "generate_python"]

_ARITH = {BinOpKind.ADD, BinOpKind.SUB, BinOpKind.MUL, BinOpKind.DIV, BinOpKind.MOD}
_BITWISE = {BinOpKind.OR, BinOpKind.XOR, BinOpKind.AND}
_SHIFT = {BinOpKind.SHL, BinOpKind.SHR, BinOpKind.ROTL, BinOpKind.ROTR}


@dataclass(frozen=True)
class GeneratedCode:
    """``source`` defines ``build(call_primitive)``, which returns ``{algorithm name: function}``."""

    source: str


# --------------------------------------------------------------- ranges --
# A range is a pair (lowest, highest); None means "no known limit".

Bound = int | None
Range = tuple[Bound, Bound]
ANY: Range = (None, None)


def _word_range(width: int) -> Range:
    return 0, (1 << width) - 1


def _inside(r: Range, limits: tuple[int, int]) -> bool:
    return r[0] is not None and r[1] is not None and limits[0] <= r[0] and r[1] <= limits[1]


def _join(a: Range | None, b: Range) -> Range:
    if a is None:
        return b
    return (None if a[0] is None or b[0] is None else min(a[0], b[0]),
            None if a[1] is None or b[1] is None else max(a[1], b[1]))


def _add(a: Range, b: Range) -> Range:
    return tuple(None if x is None or y is None else x + y for x, y in zip(a, b))


def _neg(a: Range) -> Range:
    return None if a[1] is None else -a[1], None if a[0] is None else -a[0]


def _mul(a: Range, b: Range) -> Range:
    if None not in a and None not in b:
        products = [x * y for x in a for y in b]
        return min(products), max(products)
    if a[0] is not None and b[0] is not None and a[0] >= 0 and b[0] >= 0:
        return a[0] * b[0], None
    return ANY


def _div(a: Range, b: Range) -> Range:
    """Range of ``a // b``; division by zero is reported separately, so b is never 0 here."""
    if a[0] is None or a[0] < 0 or b[0] is None or b[0] < 0:
        return ANY
    return 0 if b[1] is None else a[0] // max(b[1], 1), None if a[1] is None else a[1] // max(b[0], 1)


def _mod(a: Range, b: Range) -> Range:
    if b[0] is None or b[0] < 0:
        return ANY
    if b[1] is None:
        return (0, a[1]) if a[0] is not None and a[0] >= 0 else (0, None)
    top = max(b[1] - 1, 0)
    if a[0] is not None and a[0] >= 0 and a[1] is not None:
        top = min(top, a[1])
    return 0, top


def _bits_range(a: Range, b: Range, op: BinOpKind) -> Range:
    if a[0] is None or a[0] < 0 or b[0] is None or b[0] < 0:
        return ANY
    if op is BinOpKind.AND:
        tops = [r[1] for r in (a, b) if r[1] is not None]
        return 0, min(tops) if tops else None
    if a[1] is None or b[1] is None:
        return 0, None
    return 0, (1 << max(a[1].bit_length(), b[1].bit_length())) - 1


# ------------------------------------------------- variables and values --

@dataclass(eq=False)
class _Symbol:
    """One declared variable. Two blocks may reuse a name, so each declaration gets its own."""

    code: str
    type: Type
    changed_in_place: bool = False      # some ``x[i] = ...`` changes the list it holds
    range: Range | None = None          # all values assigned so far


@dataclass(frozen=True)
class _Value:
    """A Python expression and what is known about its result."""

    code: str
    type: Type
    range: Range = ANY                  # numbers only
    simple: bool = False                # a name or a literal: cheap to write twice
    literal: int | None = None
    fresh: bool = True                  # no variable can reach the list(s) in it
    owners: frozenset = frozenset()     # changed-in-place variables whose lists it may contain
    symbol: _Symbol | None = None       # set when it is exactly one variable


def _holds_lists(t: Type) -> bool:
    return isinstance(t, TupleT) or (isinstance(t, SeqT) and t.elem != BIT)


def _int(value: int) -> str:
    text = str(value) if abs(value) < 1 << 16 else hex(value)
    return f"({text})" if value < 0 else text


def _literal(value: int, t: Type) -> _Value:
    return _Value(_int(value), t, (value, value), simple=True, literal=value)


# ---------------------------------------------- code for whole sequences --
# These return Python expressions used inside small helper functions.

def _convert_code(x: str, src: Type, dst: Type, depth: int = 0) -> str:
    """Integers inside ``x`` become words of the type ``dst`` asks for."""
    if src == dst:
        return x
    if src == INTEGER:
        return f"{x} & {_int((1 << dst.length) - 1)}"
    item = f"x{depth}"
    if dst.elem == BIT:                 # cannot happen for checked programs
        raise AssertionError(f"cannot convert {src} to {dst}")
    return f"[{_convert_code(item, src.elem, dst.elem, depth + 1)} for {item} in {x}]"


def _copy_code(x: str, t: Type, depth: int = 0) -> str:
    if isinstance(t, TupleT):
        return "(" + "".join(_copy_code(f"{x}[{i}]", e, depth) + ", " for i, e in enumerate(t.elems)) + ")"
    if not _holds_lists(t):
        return x
    if not _holds_lists(t.elem):
        return f"{x}[:]"
    return f"[{_copy_code(f'x{depth}', t.elem, depth + 1)} for x{depth} in {x}]"


def _zero_code(t: Type) -> str:
    if not _holds_lists(t):
        return "0"
    if not _holds_lists(t.elem):
        return f"[0] * {t.length}"
    return f"[{_zero_code(t.elem)} for _ in range({t.length})]"


def _bitwise_code(op: str, a: str, b: str, t: Type, depth: int = 0) -> str:
    if not _holds_lists(t):
        return f"{a} {op} {b}"
    x, y = f"x{depth}", f"y{depth}"
    return f"[{_bitwise_code(op, x, y, t.elem, depth + 1)} for {x}, {y} in zip({a}, {b})]"


def _not_code(x: str, t: Type, depth: int = 0) -> str:
    if t == BIT:
        return f"not {x}"
    if is_word(t):
        return f"{x} ^ {_int((1 << t.length) - 1)}"
    return f"[{_not_code(f'x{depth}', t.elem, depth + 1)} for x{depth} in {x}]"


# ------------------------------------------------------------- generator --

@dataclass(frozen=True)
class _Function:
    code: str
    fresh_result: bool


@dataclass
class _Generator:
    module: CheckedModule
    helpers: dict[tuple[str, str], str] = field(default_factory=dict)
    constants: dict[str, _Value] = field(default_factory=dict)
    functions: dict[FnDef, _Function] = field(default_factory=dict)
    lines: list[str] = field(default_factory=list)

    def generate(self) -> GeneratedCode:
        names = []
        for item in self.module.ast.items:
            if isinstance(item, ConstDecl):
                self.constant(item)
            elif isinstance(item, FnDef):
                self.function(item)
            elif isinstance(item, Algorithm):
                for fn in item.functions:
                    self.function(fn)
                inputs = [(p, self.module.algorithms[item.name].input_types[p.name]) for p in item.inputs]
                body = _Body(self, f"a_{item.name}", inputs, item.body)
                self.lines += body.translate()
                names.append(f"{item.name!r}: a_{item.name}")
        out = ["# Generated by cipherLab; do not edit."]
        for (params, body), name in self.helpers.items():
            out += ["", f"def {name}({params}):", f"    return {body}"]
        out += ["", "def build(call_primitive):"]
        out += [f"    {line}" if line else "" for line in self.lines]
        out += [f"    return {{{', '.join(names)}}}", ""]
        return GeneratedCode("\n".join(out))

    def helper(self, hint: str, params: str, body: str) -> str:
        """The name of a one-line helper function; equal helpers are shared."""
        return self.helpers.setdefault((params, body), f"{hint}_{len(self.helpers) + 1}")

    def constant(self, const: ConstDecl) -> None:
        t = self.module.types[const]
        body = _Body(self, "", [], ())
        value = body.convert(body.expr(const.value), t)
        name = f"c_{const.name}"
        self.lines += [f"{name} = {value.code}", ""]
        # A number that is known now is written directly where it is used.
        self.constants[const.name] = (
            _literal(value.literal, t) if value.literal is not None
            else _Value(name, t, value.range, simple=True, fresh=not _holds_lists(t)))

    def function(self, fn: FnDef) -> None:
        name = f"f_{fn.name}_{len(self.functions) + 1}"
        body = _Body(self, name, [(p, self.module.types[p]) for p in fn.params], fn.body)
        self.lines += body.translate()
        self.functions[fn] = _Function(name, body.fresh_result)


class _Body:
    """Translates the statements of one function or algorithm."""

    def __init__(self, gen: _Generator, name: str, params: list, stmts: tuple[Stmt, ...]):
        self.gen, self.types, self.name, self.stmts = gen, gen.module.types, name, stmts
        self.params = params
        self.param_symbols = [_Symbol(f"v_{p.name}", t, range=self.type_range(t)) for p, t in params]
        self.declared: dict[tuple, _Symbol] = {}        # (statement, position) -> symbol
        self.used_names = {s.code for s in self.param_symbols}
        self.fresh_result = True
        self.widen = False
        self.start_pass()

    def start_pass(self) -> None:
        self.scopes: list[dict[str, _Symbol]] = [{p.name: s for (p, _), s in zip(self.params, self.param_symbols)}]
        self.lines: list[str] = []
        self.indent = 1
        self.temps = 0
        self.stable = True

    def translate(self) -> list[str]:
        """Repeat until the ranges and copies assumed for the variables are the ones found."""
        rounds = 0
        while True:
            self.start_pass()
            self.statements(self.stmts[:-1])
            self.return_(self.stmts[-1])
            if self.stable:
                break
            rounds += 1
            self.widen = rounds > 3
        params = ", ".join(s.code for s in self.param_symbols)
        copies = [f"    {s.code} = {self.copy(self.read(s)).code}"
                  for s in self.param_symbols if s.changed_in_place]
        return [f"def {self.name}({params}):", *copies, *self.lines, ""]

    # -------------------------------------------------------- variables --

    @staticmethod
    def type_range(t: Type) -> Range:
        return (0, 1) if t == BIT else _word_range(t.length) if is_word(t) else ANY

    def declare(self, name: str, key: tuple, t: Type) -> _Symbol:
        symbol = self.declared.get(key)
        if symbol is None:
            code, n = f"v_{name}", 2
            while code in self.used_names:
                code, n = f"v_{name}__{n}", n + 1
            self.used_names.add(code)
            symbol = self.declared[key] = _Symbol(code, t)
        self.scopes[-1][name] = symbol
        return symbol

    def lookup(self, name: str) -> _Symbol | None:
        for scope in reversed(self.scopes):
            if name in scope:
                return scope[name]
        return None

    def note_range(self, symbol: _Symbol, new: Range) -> None:
        """``symbol`` can also hold values in ``new``."""
        joined = _join(symbol.range, new)
        if joined == symbol.range:
            return
        if self.widen and symbol.range is not None:      # still growing after some rounds
            limits = self.type_range(symbol.type)
            low, high = symbol.range
            if joined[0] != low:
                low = 0 if joined[0] is not None and joined[0] >= 0 else limits[0]
            if joined[1] != high:
                high = limits[1]
            joined = low, high
        symbol.range = joined
        self.stable = False

    def read(self, symbol: _Symbol) -> _Value:
        lists = _holds_lists(symbol.type)
        return _Value(symbol.code, symbol.type, symbol.range or ANY, simple=True, fresh=not lists,
                      owners=frozenset([symbol]) if lists and symbol.changed_in_place else frozenset(),
                      symbol=symbol)

    def temp(self) -> str:
        self.temps += 1
        return f"t{self.temps}"

    def emit(self, line: str) -> None:
        self.lines.append("    " * self.indent + line)

    # ------------------------------------------------------- statements --

    def block(self, body: tuple[Stmt, ...]) -> None:
        self.scopes.append({})
        self.indent += 1
        before = len(self.lines)
        self.statements(body)
        if len(self.lines) == before:
            self.emit("pass")
        self.indent -= 1
        self.scopes.pop()

    def statements(self, body: tuple[Stmt, ...]) -> None:
        for stmt in body:
            self.statement(stmt)

    def statement(self, stmt: Stmt) -> None:
        if isinstance(stmt, Let):
            value = self.convert(self.expr(stmt.value), self.types[stmt])
            self.bind(self.declare(stmt.name, (stmt, 0), self.types[stmt]), value)
        elif isinstance(stmt, LetTuple):
            value = self.expr(stmt.value)
            symbols = [self.declare(name, (stmt, i), t)
                       for i, (name, t) in enumerate(zip(stmt.names, value.type.elems))]
            for symbol in symbols:
                self.note_range(symbol, self.type_range(symbol.type))
            self.emit(f"{', '.join(s.code for s in symbols)} = {value.code}")
            for symbol in symbols:
                part = replace(value, code=symbol.code, type=symbol.type)
                if self.must_copy(part, symbol.changed_in_place):
                    self.emit(f"{symbol.code} = {self.copy(part).code}")
        elif isinstance(stmt, Assign):
            value = self.convert(self.expr(stmt.value), self.types[stmt])
            if isinstance(stmt.target, Var):
                self.bind(self.lookup(stmt.target.name), value)
            else:
                self.assign_item(stmt.target, value)
        elif isinstance(stmt, For):
            start, end = self.expr(stmt.start), self.expr(stmt.end)
            self.scopes.append({})
            symbol = self.declare(stmt.var, (stmt, 0), INTEGER)
            low, high = start.range[0], end.range[1]
            self.note_range(symbol, (low, None if low is None or high is None else max(low, high - 1)))
            self.emit(f"for {symbol.code} in range({start.code}, {end.code}):")
            self.block(stmt.body)
            self.scopes.pop()
        elif isinstance(stmt, While):
            self.emit(f"while {self.expr(stmt.cond).code}:")
            self.block(stmt.body)
        elif isinstance(stmt, If):
            self.emit(f"if {self.expr(stmt.cond).code}:")
            self.block(stmt.then_body)
            if stmt.else_body:
                self.emit("else:")
                self.block(stmt.else_body)
        else:  # pragma: no cover - the checker rejects anything else
            raise AssertionError(f"cannot translate {type(stmt).__name__}")

    def bind(self, symbol: _Symbol, value: _Value) -> None:
        if self.must_copy(value, symbol.changed_in_place):
            value = self.copy(value)
        if not _holds_lists(symbol.type):
            self.note_range(symbol, value.range)
        self.emit(f"{symbol.code} = {value.code}")

    def must_copy(self, value: _Value, into_changed: bool) -> bool:
        return _holds_lists(value.type) and not value.fresh and (into_changed or bool(value.owners))

    def copy(self, value: _Value) -> _Value:
        t = value.type
        if isinstance(t, SeqT) and not _holds_lists(t.elem):
            code = f"{value.code}[:]"
        else:
            code = f"{self.gen.helper('copy', 'x', _copy_code('x', t))}({value.code})"
        return _Value(code, t)

    def assign_item(self, target: Index, value: _Value) -> None:
        """``x[i] = value``, ``x[i][j] = value``, or one bit of a word."""
        root = target
        while isinstance(root, Index):
            root = root.target
        symbol = self.lookup(root.name)
        if _holds_lists(symbol.type) and not symbol.changed_in_place:
            symbol.changed_in_place = True               # earlier uses must be translated again
            self.stable = False
        if self.must_copy(value, True):
            value = self.copy(value)

        container = self.types[target.target]
        if _holds_lists(container):
            self.emit(f"{self.place(target)} = {value.code}")
            return
        # A bit of a word, or a byte of a Bytes variable: compute the new word, store that.
        item = self.temp()
        self.emit(f"{item} = {value.code}")
        place = self.place(target.target)
        word = self.temp()                               # read first: its own indexes may be wrong
        self.emit(f"{word} = {place}")
        index = self.expr(target.index)
        if container == BYTES:
            self.emit(f"{place} = set_byte({word}, {index.code}, {item})")
            return
        width = container.length
        if index.literal is not None and 0 <= index.literal < width:
            bit = _int(1 << (width - 1 - index.literal))
        else:
            bit = self.temp()
            self.emit(f"{bit} = 1 << {width - 1} - ({self.checked_index(index, width)})")
        self.emit(f"{place} = {word} | {bit} if {item} else {word} & ~{bit}")
        if isinstance(target.target, Var):
            self.note_range(symbol, _word_range(width))

    def place(self, target: Expr) -> str:
        """Code for a variable or an element of it, on the left of ``=``."""
        if isinstance(target, Var):
            return self.lookup(target.name).code
        index = self.checked_index(self.expr(target.index), self.types[target.target].length)
        return f"{self.place(target.target)}[{index}]"

    def return_(self, ret: Return) -> None:
        t = self.types[ret]
        if len(ret.values) == 1:
            values = [self.convert(self.expr(ret.values[0]), t)]
        else:
            values = [self.convert(self.expr(v), elem) for v, elem in zip(ret.values, t.elems)]
        self.fresh_result = True
        codes = []
        for i, value in enumerate(values):
            if _holds_lists(value.type) and not value.fresh:
                others = [v for j, v in enumerate(values) if j != i]
                owned = value.symbol is not None and value.symbol.changed_in_place
                if owned and not any(value.symbol in v.owners for v in others):
                    pass                                 # its only list, and the function ends here
                elif value.owners:
                    value = self.copy(value)
                else:
                    self.fresh_result = False
            codes.append(value.code)
        self.emit("return " + ", ".join(codes))

    # ------------------------------------------------------ conversions --

    def exact(self, value: _Value) -> _Value:
        """Reduce a word expression that may be outside 0 .. 2**n - 1."""
        if not is_word(value.type) or _inside(value.range, _word_range(value.type.length)):
            return value
        top = (1 << value.type.length) - 1
        if value.literal is not None:
            return _literal(value.literal & top, value.type)
        return _Value(f"({value.code} & {_int(top)})", value.type, (0, top))

    def convert(self, value: _Value, t: Type) -> _Value:
        """The implicit conversions: Integer to a word, and ``Bytes`` <-> ``[n][8]``."""
        if value.type == t:
            return value
        if value.type == INTEGER:
            return self.exact(replace(value, type=t, symbol=None))
        if t == BYTES:
            return _Value(f"bytes({value.code})", t)
        if value.type == BYTES:
            return _Value(f"fixed_bytes({value.code}, {t.length}, {str(t)!r})", t)
        name = self.gen.helper("convert", "x", _convert_code("x", value.type, t))
        return _Value(f"{name}({value.code})", t)

    # ------------------------------------------------------ expressions --

    def expr(self, expr: Expr) -> _Value:
        return self.exact(self.raw(expr))

    def raw(self, expr: Expr) -> _Value:
        """Like :meth:`expr`, but a word may still need reducing modulo 2**n."""
        t = self.types[expr]
        if isinstance(expr, IntLit):
            return _literal(expr.value, t)
        if isinstance(expr, BytesLit):
            return _Value(f"[{', '.join(map(str, expr.value))}]", t)
        if isinstance(expr, Var):
            symbol = self.lookup(expr.name)
            return self.read(symbol) if symbol is not None else self.gen.constants[expr.name]
        if isinstance(expr, SeqLit):
            return self.sequence(expr, t)
        if isinstance(expr, UnOp):
            return self.unary(expr, t)
        if isinstance(expr, BinOp):
            return self.binary(expr, t)
        if isinstance(expr, Call):
            return self.call(expr, t)
        if isinstance(expr, Index):
            return self.index(expr, t)
        if isinstance(expr, Slice):
            start, end = self.expr(expr.start), self.expr(expr.end)
            return self.slice(self.raw(expr.target), start, end.literal - start.literal, t)
        if isinstance(expr, SliceFrom):
            return self.slice(self.raw(expr.target), self.expr(expr.start), t.length, t)
        raise AssertionError(f"cannot translate {type(expr).__name__}")  # pragma: no cover

    def sequence(self, expr: SeqLit, t: SeqT) -> _Value:
        items = [self.convert(self.expr(item), t.elem) for item in expr.items]
        if t.elem == BIT:                                # a list of bits is a word
            n = len(items)
            code = " | ".join(f"({item.code} << {n - 1 - i})" for i, item in enumerate(items))
            return _Value(f"({code})", t, _word_range(n))
        return _Value(f"[{', '.join(item.code for item in items)}]", t,
                      fresh=all(item.fresh for item in items),
                      owners=frozenset().union(*(item.owners for item in items)))

    def unary(self, expr: UnOp, t: Type) -> _Value:
        value = self.raw(expr.operand)
        if expr.op is UnOpKind.NEG:
            if value.literal is not None:
                return _literal(-value.literal, t)
            return _Value(f"(-{value.code})", t, _neg(value.range))
        if t == BIT:
            return _Value(f"(not {value.code})", t, (0, 1))
        if is_word(t):
            value = self.exact(value)
            return _Value(f"({value.code} ^ {_int((1 << t.length) - 1)})", t, _word_range(t.length))
        return _Value(f"{self.gen.helper('invert', 'x', _not_code('x', t))}({value.code})", t)

    def binary(self, expr: BinOp, t: Type) -> _Value:
        op = expr.op
        if op in _ARITH:
            return self.arithmetic(op, self.raw(expr.left), self.raw(expr.right), t)
        if op in _BITWISE:
            a, b = self.raw(expr.left), self.raw(expr.right)
            if _holds_lists(t):
                a, b = self.convert(a, t), self.convert(b, t)
                name = self.gen.helper("bitwise", "a, b", _bitwise_code(op.value, "a", "b", t))
                return _Value(f"{name}({a.code}, {b.code})", t)
            return _Value(f"({a.code} {op.value} {b.code})", t, _bits_range(a.range, b.range, op))
        if op in _SHIFT:
            return self.shift(op, self.raw(expr.left), self.expr(expr.right), t)
        if op is BinOpKind.CONCAT:
            return self.concat(self.expr(expr.left), self.expr(expr.right), t)

        a, b = self.expr(expr.left), self.expr(expr.right)
        if op in (BinOpKind.EQ, BinOpKind.NE):           # both sides in their common type
            common = unify(a.type, b.type)
            a, b = self.convert(a, common), self.convert(b, common)
        return _Value(f"({a.code} {op.value} {b.code})", BIT, (0, 1))

    def arithmetic(self, op: BinOpKind, a: _Value, b: _Value, t: Type) -> _Value:
        if op in (BinOpKind.DIV, BinOpKind.MOD):
            a, b = self.exact(a), self.exact(b)
        elif op is BinOpKind.MUL and is_word(t):         # keep the numbers small
            a, b = (self.exact(v) if not _inside(v.range, _word_range(t.length + 8)) else v for v in (a, b))
        if a.literal is not None and b.literal is not None and not (
                op in (BinOpKind.DIV, BinOpKind.MOD) and b.literal == 0):
            x, y = a.literal, b.literal
            return _literal({"+": lambda: x + y, "-": lambda: x - y, "*": lambda: x * y,
                             "/": lambda: x // y, "%": lambda: x % y}[op.value](), t)
        if op is BinOpKind.ADD:
            return _Value(f"({a.code} + {b.code})", t, _add(a.range, b.range))
        if op is BinOpKind.SUB:
            return _Value(f"({a.code} - {b.code})", t, _add(a.range, _neg(b.range)))
        if op is BinOpKind.MUL:
            return _Value(f"({a.code} * {b.code})", t, _mul(a.range, b.range))
        low, high = b.range
        never_zero = (low is not None and low > 0) or (high is not None and high < 0)
        divisor = b.code if never_zero else f"({b.code} or division_by_zero())"
        if op is BinOpKind.DIV:
            return _Value(f"({a.code} // {divisor})", t, _div(a.range, b.range))
        return _Value(f"({a.code} % {divisor})", t, _mod(a.range, b.range))

    def shift(self, op: BinOpKind, a: _Value, amount: _Value, t: SeqT) -> _Value:
        width, n = t.length, amount.literal
        if n is None or n < 0:
            name = {"<<": "shift_left", ">>": "shift_right", "<<<": "rotate_left", ">>>": "rotate_right"}[op.value]
            args = f"{self.exact(a).code}, {amount.code}" + ("" if op is BinOpKind.SHR else f", {width}")
            return _Value(f"{name}({args})", t, _word_range(width))
        if op is BinOpKind.SHL:
            if n >= width:
                return _Value(f"({a.code} & 0)", t, (0, 0))
            return _Value(f"({a.code} << {n})", t, _mul(a.range, (1 << n, 1 << n)))
        a = self.exact(a)
        if op is BinOpKind.SHR:
            return _Value(f"({a.code} >> {n})", t, (a.range[0] >> n, a.range[1] >> n))
        n %= width
        if op is BinOpKind.ROTR:
            n = (width - n) % width
        if n == 0:
            return a
        first = second = a.code
        if not a.simple:
            second = self.temp()
            first = f"({second} := {a.code})"
        return _Value(f"({first} << {n} | {second} >> {width - n})", t, (0, (1 << (width + n)) - 1))

    def concat(self, a: _Value, b: _Value, t: Type) -> _Value:
        if t == BYTES:
            return _Value(f"({self.convert(a, BYTES).code} + {self.convert(b, BYTES).code})", t)
        if is_word(t):
            if a.literal == 0:                           # padding with zero bits changes nothing
                return replace(b, type=t, symbol=None)
            size = b.type.length
            low = (a.range[0] << size) + b.range[0]
            return _Value(f"({a.code} << {size} | {b.code})", t, (low, (a.range[1] << size) + b.range[1]))
        a = self.convert(a, SeqT(a.type.length, t.elem))
        b = self.convert(b, SeqT(b.type.length, t.elem))
        flat = not _holds_lists(t.elem)
        return _Value(f"({a.code} + {b.code})", t, fresh=flat or (a.fresh and b.fresh),
                      owners=frozenset() if flat else a.owners | b.owners)

    def checked_index(self, index: _Value, length: int) -> str:
        """Code for an index that is certainly inside a sequence of ``length`` elements."""
        low, high = index.range
        if _inside(index.range, (0, length - 1)):
            return index.code
        test = "{} < " + str(length) if low is not None and low >= 0 else "0 <= {} < " + str(length)
        if index.simple:
            return f"{index.code} if {test.format(index.code)} else bad_index({index.code}, {length})"
        name = self.temp()
        return f"{name} if {test.format(f'({name} := {index.code})')} else bad_index({name}, {length})"

    def index(self, expr: Index, t: Type) -> _Value:
        target, index = self.expr(expr.target), self.expr(expr.index)
        if target.type == BYTES:
            return _Value(f"get_byte({target.code}, {index.code})", t, (0, 255))
        length = target.type.length
        if is_word(target.type):
            if index.literal is not None and 0 <= index.literal < length:
                shift = length - 1 - index.literal
                return _Value(f"({target.code} >> {shift} & 1)", t, (0, 1))
            return _Value(f"({target.code} >> {length - 1} - ({self.checked_index(index, length)}) & 1)", t, (0, 1))
        return _Value(f"{target.code}[{self.checked_index(index, length)}]", t, self.type_range(t),
                      fresh=target.fresh or not _holds_lists(t),
                      owners=target.owners if _holds_lists(t) else frozenset())

    def slice(self, target: _Value, start: _Value, count: int, t: SeqT) -> _Value:
        """``count`` elements from ``start``."""
        if target.type == BYTES:
            return _Value(f"take_bytes({target.code}, {start.code}, {count})", t)
        length = target.type.length
        if not _inside(start.range, (0, length - count)):
            name = self.temp()
            start = _Value(f"({name} if 0 <= ({name} := {start.code}) <= {length - count}"
                           f" else bad_slice({name}, {count}, {length}))", INTEGER, (0, length - count))
        if is_word(t):
            top = _int((1 << count) - 1)
            if start.literal is None:
                return _Value(f"({self.exact(target).code} >> {length - count} - {start.code} & {top})", t,
                              _word_range(count))
            shift = length - count - start.literal       # the bits above are cut off by the mask
            code = f"{target.code} >> {shift}" if shift else target.code
            return _Value(f"({code} & {top})", t, _word_range(count))
        if start.literal is not None:
            code = f"{target.code}[{start.literal}:{start.literal + count}]"
        elif start.simple:
            code = f"{target.code}[{start.code}:{start.code} + {count}]"
        else:
            name = self.temp()
            code = f"{target.code}[({name} := {start.code}):{name} + {count}]"
        flat = not _holds_lists(t.elem)
        return _Value(code, t, fresh=flat or target.fresh, owners=frozenset() if flat else target.owners)

    # ------------------------------------------------------------ calls --

    def call(self, expr: Call, t: Type) -> _Value:
        fn = self.gen.module.call_targets.get(expr)
        if fn is not None:
            args = [self.convert(self.expr(arg), self.types[p]) for p, arg in zip(fn.params, expr.args)]
            target = self.gen.functions[fn]
            fresh = target.fresh_result or not _holds_lists(t)
            return _Value(f"{target.code}({', '.join(a.code for a in args)})", t, self.type_range(t), fresh=fresh,
                          owners=frozenset() if fresh else frozenset().union(*(a.owners for a in args)))
        name = expr.func
        if name == "zero":
            if not _holds_lists(t):
                return _literal(0, t)
            return _Value(f"({_zero_code(t)})", t)
        if name == "reverse":
            value = self.expr(expr.args[0])
            if is_word(t):
                return _Value(f"reverse_bits({value.code}, {t.length})", t, _word_range(t.length))
            return replace(value, code=f"{value.code}[::-1]", simple=False, symbol=None,
                           fresh=value.fresh or not _holds_lists(t.elem),
                           owners=value.owners if _holds_lists(t.elem) else frozenset())
        if name in ("join", "join_le"):
            return self.join(self.expr(expr.args[0]), t, little=name == "join_le")
        if name in ("split", "split_le"):
            return self.split(self.expr(expr.args[0]), t, name)
        return self.primitive(expr, t)

    def join(self, value: _Value, t: SeqT, little: bool) -> _Value:
        part = value.type.elem
        if is_word(part):                                # words -> one long word
            order = "little" if little else "big"
            code = (f"int.from_bytes({value.code}, {order!r})" if part.length == 8
                    else f"join_words({value.code}, {part.length}, {little})")
            return _Value(code, t, _word_range(t.length))
        parts = "reversed(x)" if little else "x"
        name = self.gen.helper("flatten", "x", f"[y for part in {parts} for y in part]")
        flat = not _holds_lists(t.elem)
        return _Value(f"{name}({value.code})", t, fresh=flat or value.fresh,
                      owners=frozenset() if flat else value.owners)

    def split(self, value: _Value, t: SeqT, name: str) -> _Value:
        if value.type == BYTES:                          # the length is only known when it runs
            return _Value(f"{self.decoder(t)}({value.code}, 'The argument of split')", t)
        little = name == "split_le"
        count, size = t.length, t.elem.length
        value = self.convert(value, SeqT(count * size, t.elem.elem))
        if is_word(t.elem):                              # one long word -> words
            if size == 8:
                return _Value(f"list(({value.code}).to_bytes({count}, {'little' if little else 'big'!r}))", t)
            if count > 4:
                return _Value(f"split_word({value.code}, {count}, {size}, {little})", t)
            word, top = value.code, _int((1 << size) - 1)    # a few parts: write them out
            if not value.simple:
                word = self.temp()
            shifts = [i * size for i in (range(count) if little else reversed(range(count)))]
            first = word if value.simple else f"({word} := {value.code})"
            parts = [f"{first if i == 0 else word} >> {shift} & {top}" for i, shift in enumerate(shifts)]
            return _Value(f"[{', '.join(parts)}]", t)
        starts = f"range({(count - 1) * size}, -1, -{size})" if little else f"range(0, {count * size}, {size})"
        helper = self.gen.helper("chunks", "x", f"[x[i:i + {size}] for i in {starts}]")
        flat = not _holds_lists(t.elem.elem)
        return _Value(f"{helper}({value.code})", t, fresh=flat or value.fresh,
                      owners=frozenset() if flat else value.owners)

    def decoder(self, t: Type) -> str:
        return self.gen.helper("decode", "data, what", f"decode(data, {_type_code(t)}, what)")

    def primitive(self, expr: Call, t: Type) -> _Value:
        args = []
        for arg in expr.args:
            value = self.expr(arg)
            args.append((self.convert(value, BYTES) if is_bytes_like(value.type) else value).code)
        length = t.length if isinstance(t, SeqT) else None
        code = f"call_primitive({', '.join([repr(expr.func), repr(length), *args])})"
        return _Value(f"list({code})" if is_byte_seq(t) else code, t)


def _type_code(t: Type) -> str:
    """The type as a Python expression, for the generated source."""
    if isinstance(t, SeqT):
        return f"SeqT({t.length}, {_type_code(t.elem)})"
    return {BIT: "BIT", BYTES: "BYTES", INTEGER: "INTEGER"}[t]


def generate_python(module: CheckedModule) -> GeneratedCode:
    """Translate every constant, function and algorithm of a checked module."""
    return _Generator(module).generate()
