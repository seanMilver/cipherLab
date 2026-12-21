"""Runs checked cipherLab programs, with one of two engines.

``python`` (the default) translates the program to Python functions once and runs those;
see :mod:`cipherlab.compiler.pygen`. ``interpreter``, defined in this file, is much slower
but follows the language rules one by one, so the tests use it to check the translation.

The interpreter walks the checked AST and takes everything it needs from the checker's
tables: the type of each node (literal widths, the target of ``split``,
conversions at ``let``/return/call boundaries) and which function each call
refers to. It never re-derives types itself.

Cryptographic primitives are not part of the language: they live in a small
registry so that adapters for vetted libraries can be added without changing
the language.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Mapping

from cipherlab.compiler.checker import CheckedAlgorithm, CheckedModule
from cipherlab.compiler.types import BYTES, INTEGER, SeqT, TupleT, Type, is_bytes_like, is_word
from cipherlab.frontend.ast import (
    Assign, BinOp, BinOpKind, BytesLit, Call, ConstDecl, Expr, For, If, Index, IntLit, Let, LetTuple, Return,
    SeqLit, Slice, SliceFrom, Stmt, UnOp, UnOpKind, Var, While,
)

from .compiled import compiled
from .values import ExecutionError, Value, Word, convert, decode, encode, from_bits, to_bits

__all__ = ["DEFAULT_ENGINE", "DEFAULT_PRIMITIVES", "ENGINES", "ExecutionError", "Primitive", "execute"]

Primitive = Callable[..., bytes]

ENGINES = ("python", "interpreter")
DEFAULT_ENGINE = "python"


DEFAULT_PRIMITIVES: dict[str, Primitive] = {
    "sha3_256": lambda data: hashlib.sha3_256(data).digest(),
    "sha3_512": lambda data: hashlib.sha3_512(data).digest(),
    "shake128": lambda data, length: hashlib.shake_128(data).digest(length),
    "shake256": lambda data, length: hashlib.shake_256(data).digest(length),
}


def _number(value: Value) -> int:
    if isinstance(value, Word):
        return value.value
    return int(value)


def _equal(a: Value, b: Value) -> bool:
    if isinstance(a, Word) or isinstance(b, Word):
        width = a.width if isinstance(a, Word) else b.width
        return Word.of(_number(a), width) == Word.of(_number(b), width)
    if isinstance(a, tuple) and isinstance(b, tuple):
        return len(a) == len(b) and all(_equal(x, y) for x, y in zip(a, b))
    return a == b


def _bitwise(op: BinOpKind, a: Value, b: Value) -> Value:
    if isinstance(a, tuple):
        return tuple(_bitwise(op, x, y) for x, y in zip(a, b))
    if isinstance(a, Word):
        x, y = a.value, b.value
    else:
        x, y = int(a), int(b)
    result = x | y if op is BinOpKind.OR else x ^ y if op is BinOpKind.XOR else x & y
    return Word(result, a.width) if isinstance(a, Word) else bool(result)


def _bitwise_not(value: Value) -> Value:
    if isinstance(value, tuple):
        return tuple(_bitwise_not(item) for item in value)
    if isinstance(value, Word):
        return Word.of(~value.value, value.width)
    return not value


def _arith(op: BinOpKind, x: int, y: int) -> int:
    if op in (BinOpKind.DIV, BinOpKind.MOD) and y == 0:
        raise ExecutionError("Division by zero")
    return {
        BinOpKind.ADD: lambda: x + y,
        BinOpKind.SUB: lambda: x - y,
        BinOpKind.MUL: lambda: x * y,
        BinOpKind.DIV: lambda: x // y,
        BinOpKind.MOD: lambda: x % y,
    }[op]()


def _shift(op: BinOpKind, word: Word, amount: int) -> Word:
    if amount < 0:
        raise ExecutionError(f"Shift amount must not be negative, got {amount}")
    v, w = word.value, word.width
    if op is BinOpKind.SHL:
        return Word.of(v << amount, w) if amount < w else Word(0, w)
    if op is BinOpKind.SHR:
        return Word(v >> amount, w)
    amount %= w
    if op is BinOpKind.ROTR:
        amount = (w - amount) % w
    return Word.of((v << amount) | (v >> (w - amount)), w)


def _reverse(value: Value) -> Value:
    if isinstance(value, Word):                       # a word is a sequence of bits
        return Word(int(format(value.value, f"0{value.width}b")[::-1], 2), value.width)
    return tuple(reversed(value))


def _length(container: Value) -> int:
    return container.width if isinstance(container, Word) else len(container)


def _check_index(container: Value, i: int) -> None:
    if not 0 <= i < _length(container):
        raise ExecutionError(f"Index {i} is out of range for a sequence of length {_length(container)}")


def _get_item(container: Value, i: int) -> Value:
    _check_index(container, i)
    if isinstance(container, Word):
        return bool((container.value >> (container.width - 1 - i)) & 1)
    if isinstance(container, bytes):
        return Word(container[i], 8)
    return container[i]


def _set_item(container: Value, i: int, item: Value) -> Value:
    _check_index(container, i)
    if isinstance(container, Word):
        bit = 1 << (container.width - 1 - i)
        return Word((container.value | bit) if item else (container.value & ~bit), container.width)
    if isinstance(container, bytes):
        return container[:i] + bytes([_number(item)]) + container[i + 1:]
    return container[:i] + (item,) + container[i + 1:]


def _take(container: Value, start: int, end: int) -> Value:
    """Elements ``start`` (inclusive) to ``end`` (exclusive)."""
    if start < 0 or end > _length(container):
        raise ExecutionError(f"Slice [{start} .. {end}] is out of range for a sequence "
                             f"of length {_length(container)}")
    if isinstance(container, Word):
        return Word.of(container.value >> (container.width - end), end - start)
    if isinstance(container, bytes):
        return tuple(Word(byte, 8) for byte in container[start:end])
    return container[start:end]


def _call_primitive(primitives: Mapping[str, Primitive], name: str, length: int | None, args) -> bytes:
    """Call a primitive and check that it returned bytes (``length`` of them, when that is known)."""
    try:
        primitive = primitives[name]
    except KeyError:
        raise ExecutionError(f"Primitive {name!r} was not given to execute()") from None
    try:
        result = primitive(*args)
    except TypeError as exc:
        raise ExecutionError(f"Invalid arguments for primitive {name!r}: {exc}") from exc
    if not isinstance(result, bytes):
        raise ExecutionError(f"Primitive {name!r} returned {type(result).__name__}, expected bytes")
    if length is not None and len(result) != length:
        raise ExecutionError(f"Primitive {name!r} returned {len(result)} bytes, expected {length}")
    return result


class _Interpreter:
    def __init__(self, module: CheckedModule, primitives: Mapping[str, Primitive]):
        self.types = module.types
        self.call_targets = module.call_targets
        self.primitives = primitives
        # Module constants, evaluated once in source order.
        self.constants: dict[str, Value] = {}
        for item in module.ast.items:
            if isinstance(item, ConstDecl):
                self.constants[item.name] = convert(self.eval(item.value, {}), self.types[item])

    # ---------------------------------------------------------- statements --

    def run_body(self, body: tuple[Stmt, ...], env: dict[str, Value]) -> Value:
        for stmt in body[:-1]:
            self.execute(stmt, env)
        ret = body[-1]
        assert isinstance(ret, Return)
        result_type = self.types[ret]
        if len(ret.values) == 1:
            return convert(self.eval(ret.values[0], env), result_type)
        return tuple(
            convert(self.eval(value, env), elem) for value, elem in zip(ret.values, result_type.elems)
        )

    def execute(self, stmt: Stmt, env: dict[str, Value]) -> None:
        if isinstance(stmt, Let):
            env[stmt.name] = convert(self.eval(stmt.value, env), self.types[stmt])
        elif isinstance(stmt, LetTuple):
            for name, value in zip(stmt.names, self.eval(stmt.value, env)):
                env[name] = value
        elif isinstance(stmt, Assign):
            self.store(stmt.target, convert(self.eval(stmt.value, env), self.types[stmt]), env)
        elif isinstance(stmt, For):
            for i in range(_number(self.eval(stmt.start, env)), _number(self.eval(stmt.end, env))):
                env[stmt.var] = i
                for inner in stmt.body:
                    self.execute(inner, env)
        elif isinstance(stmt, While):
            while self.eval(stmt.cond, env):
                for inner in stmt.body:
                    self.execute(inner, env)
        elif isinstance(stmt, If):
            for inner in stmt.then_body if self.eval(stmt.cond, env) else stmt.else_body:
                self.execute(inner, env)
        else:  # pragma: no cover - the checker rejects anything else
            raise ExecutionError(f"Cannot execute {type(stmt).__name__}")

    def store(self, target: Expr, value: Value, env: dict[str, Value]) -> None:
        if isinstance(target, Var):
            env[target.name] = value
            return
        assert isinstance(target, Index)
        container = self.eval(target.target, env)
        updated = _set_item(container, _number(self.eval(target.index, env)), value)
        self.store(target.target, updated, env)

    # --------------------------------------------------------- expressions --

    def eval(self, expr: Expr, env: dict[str, Value]) -> Value:
        t = self.types[expr]

        if isinstance(expr, IntLit):
            return Word.of(expr.value, t.length) if is_word(t) else expr.value
        if isinstance(expr, BytesLit):
            return tuple(Word(byte, 8) for byte in expr.value)
        if isinstance(expr, Var):
            return env[expr.name] if expr.name in env else self.constants[expr.name]
        if isinstance(expr, SeqLit):
            return convert(tuple(self.eval(item, env) for item in expr.items), t)

        if isinstance(expr, UnOp):
            operand = convert(self.eval(expr.operand, env), t)
            if expr.op is UnOpKind.NOT:
                return _bitwise_not(operand)
            return -operand if t == INTEGER else Word.of(-operand.value, operand.width)

        if isinstance(expr, BinOp):
            return self.eval_binop(expr, t, env)

        if isinstance(expr, Call):
            return self.eval_call(expr, t, env)

        if isinstance(expr, Index):
            return _get_item(self.eval(expr.target, env), _number(self.eval(expr.index, env)))

        if isinstance(expr, Slice):
            target = self.eval(expr.target, env)
            return _take(target, _number(self.eval(expr.start, env)), _number(self.eval(expr.end, env)))

        if isinstance(expr, SliceFrom):
            target, start = self.eval(expr.target, env), _number(self.eval(expr.start, env))
            return _take(target, start, start + t.length)

        raise ExecutionError(f"Cannot evaluate {type(expr).__name__}")  # pragma: no cover

    def eval_binop(self, expr: BinOp, t: Type, env: dict[str, Value]) -> Value:
        op = expr.op
        left, right = self.eval(expr.left, env), self.eval(expr.right, env)

        if op in (BinOpKind.OR, BinOpKind.XOR, BinOpKind.AND):
            return _bitwise(op, convert(left, t), convert(right, t))
        if op in (BinOpKind.ADD, BinOpKind.SUB, BinOpKind.MUL, BinOpKind.DIV, BinOpKind.MOD):
            result = _arith(op, _number(left), _number(right))
            return result if t == INTEGER else Word.of(result, t.length)
        if op in (BinOpKind.SHL, BinOpKind.SHR, BinOpKind.ROTL, BinOpKind.ROTR):
            return _shift(op, convert(left, t), _number(right))
        if op is BinOpKind.CONCAT:
            if t == BYTES:
                return encode(left, self.types[expr.left]) + encode(right, self.types[expr.right])
            if is_word(t):
                right_word = convert(right, self.types[expr.right])
                return Word((_number(left) << right_word.width) | right_word.value, t.length)
            return convert(tuple(left) + tuple(right), t)
        if op is BinOpKind.EQ:
            return _equal(left, right)
        if op is BinOpKind.NE:
            return not _equal(left, right)
        x, y = _number(left), _number(right)
        return {BinOpKind.LT: x < y, BinOpKind.LE: x <= y, BinOpKind.GT: x > y, BinOpKind.GE: x >= y}[op]

    def eval_call(self, expr: Call, t: Type, env: dict[str, Value]) -> Value:
        fn = self.call_targets.get(expr)
        if fn is not None:
            frame = {
                param.name: convert(self.eval(arg, env), self.types[param])
                for param, arg in zip(fn.params, expr.args)
            }
            return self.run_body(fn.body, frame)

        name = expr.func
        if name == "zero":
            return from_bits(0, t)
        if name in ("join", "split", "join_le", "split_le", "reverse"):
            (arg,) = expr.args
            value, arg_type = self.eval(arg, env), self.types[arg]
            if name == "reverse":
                return _reverse(value)
            if name == "join_le":                     # element 0 becomes the least significant part
                value = _reverse(value)
            if arg_type == BYTES:                     # split(some_bytes)
                result = decode(value, t, f"The argument of {name}")
            else:                                     # same bits, new shape
                result = from_bits(to_bits(value, arg_type), t)
            return _reverse(result) if name == "split_le" else result

        return self.call_primitive(expr, t, env)

    def call_primitive(self, expr: Call, t: Type, env: dict[str, Value]) -> Value:
        arguments = []
        for arg in expr.args:
            value, arg_type = self.eval(arg, env), self.types[arg]
            arguments.append(encode(value, arg_type) if is_bytes_like(arg_type) else _number(value))
        length = t.length if isinstance(t, SeqT) else None
        return convert(_call_primitive(self.primitives, expr.func, length, arguments), t)


def execute(
    program: CheckedModule | CheckedAlgorithm,
    inputs: Mapping[str, bytes],
    primitives: Mapping[str, Primitive] | None = None,
    algorithm: str | None = None,
    engine: str | None = None,
) -> dict[str, bytes]:
    """Run one algorithm on byte-string inputs and return its outputs by name.

    ``program`` is what :func:`~cipherlab.compiler.compiler.compile_source`
    returns; ``algorithm`` picks one when the file defines several. Each input
    is decoded into its declared type (``[16][8]`` needs exactly 16 bytes,
    ``[32]`` needs 4 bytes, big-endian) and each output is encoded back to
    bytes the same way. ``engine`` is one of :data:`ENGINES`.
    """
    engine = engine or DEFAULT_ENGINE
    if engine not in ENGINES:
        raise ValueError(f"unknown engine {engine!r}; choose one of: {', '.join(ENGINES)}")
    if isinstance(program, CheckedAlgorithm):
        raise TypeError("execute() takes the CheckedModule returned by compile_source; "
                        "select the algorithm with algorithm=...")
    target = program.algorithm(algorithm)

    expected_names, provided_names = set(target.input_types), set(inputs)
    if expected_names != provided_names:
        details = []
        if missing := sorted(expected_names - provided_names):
            details.append(f"missing inputs: {', '.join(missing)}")
        if extra := sorted(provided_names - expected_names):
            details.append(f"unexpected inputs: {', '.join(extra)}")
        raise ExecutionError("; ".join(details))

    for name in target.input_types:
        if not isinstance(inputs[name], bytes):
            raise ExecutionError(f"Input {name!r} must be bytes")
    registry = dict(DEFAULT_PRIMITIVES)
    if primitives:
        registry.update(primitives)
    if engine == "python":
        return compiled(program).run(target, inputs, registry, _call_primitive)

    env = {name: decode(inputs[name], t, f"Input {name!r}") for name, t in target.input_types.items()}
    result = _Interpreter(program, registry).run_body(target.ast.body, env)
    values = (result,) if len(target.outputs) == 1 else result
    return {name: encode(value, t) for (name, t), value in zip(target.outputs, values)}
