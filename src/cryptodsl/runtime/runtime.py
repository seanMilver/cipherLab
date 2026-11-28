"""Interpreter for checked CryptoDSL programs.

It walks the checked AST and takes every type it needs (literal widths, the
target of ``split``, conversions at ``let``/return/call boundaries) from the
checker's type table, so it never re-derives types itself.

Cryptographic primitives are not part of the language: they live in a small
registry so that adapters for vetted libraries can be added without changing
the language.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Mapping

from cryptodsl.compiler.checker import CheckedAlgorithm
from cryptodsl.compiler.types import BIT, BYTES, INTEGER, SeqT, Type, is_word
from cryptodsl.frontend.ast import (
    Assign, BinOp, BinOpKind, BytesLit, Call, Expr, For, If, Index, IntLit, Let, Return, SeqLit, Slice,
    Stmt, UnOp, UnOpKind, Var,
)

from .values import ExecutionError, Value, Word, convert, decode, encode, from_bits, to_bits

__all__ = ["DEFAULT_PRIMITIVES", "ExecutionError", "Primitive", "execute"]

Primitive = Callable[..., bytes]


def _sha3_256(data: bytes) -> bytes:
    return hashlib.sha3_256(data).digest()


DEFAULT_PRIMITIVES: dict[str, Primitive] = {"sha3_256": _sha3_256}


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


class _Interpreter:
    def __init__(self, program: CheckedAlgorithm, primitives: Mapping[str, Primitive]):
        self.types = program.types
        self.functions = {fn.name: fn for fn in program.ast.functions}
        self.primitives = primitives

    # ---------------------------------------------------------- statements --

    def run_body(self, body: tuple[Stmt, ...], env: dict[str, Value]) -> Value:
        for stmt in body[:-1]:
            self.execute(stmt, env)
        ret = body[-1]
        assert isinstance(ret, Return)
        return convert(self.eval(ret.value, env), self.types[ret])

    def execute(self, stmt: Stmt, env: dict[str, Value]) -> None:
        if isinstance(stmt, Let):
            env[stmt.name] = convert(self.eval(stmt.value, env), self.types[stmt])
        elif isinstance(stmt, Assign):
            self.store(stmt.target, convert(self.eval(stmt.value, env), self.types[stmt]), env)
        elif isinstance(stmt, For):
            for i in range(_number(self.eval(stmt.start, env)), _number(self.eval(stmt.end, env))):
                env[stmt.var] = i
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
            return env[expr.name]
        if isinstance(expr, SeqLit):
            return tuple(self.eval(item, env) for item in expr.items)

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
            container = self.eval(expr.target, env)
            start, end = _number(self.eval(expr.start, env)), _number(self.eval(expr.end, env))
            if end > _length(container):
                raise ExecutionError(f"Slice [{start} .. {end}] is out of range for a sequence "
                                     f"of length {_length(container)}")
            if isinstance(container, Word):
                return Word.of(container.value >> (container.width - end), end - start)
            if isinstance(container, bytes):
                return tuple(Word(byte, 8) for byte in container[start:end])
            return container[start:end]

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
        name = expr.func

        if name in ("join", "split"):
            (arg,) = expr.args
            value, arg_type = self.eval(arg, env), self.types[arg]
            if arg_type == BYTES:                        # split(some_bytes)
                return decode(value, t, "The argument of split")
            return from_bits(to_bits(value, arg_type), t)  # same bits, new shape

        if name in self.functions:
            fn = self.functions[name]
            frame = {
                param.name: convert(self.eval(arg, env), self.types[param])
                for param, arg in zip(fn.params, expr.args)
            }
            return self.run_body(fn.body, frame)

        try:
            primitive = self.primitives[name]
        except KeyError:
            raise ExecutionError(f"Unknown primitive {name!r}") from None
        arguments = [encode(self.eval(arg, env), self.types[arg]) for arg in expr.args]
        try:
            value = primitive(*arguments)
        except TypeError as exc:
            raise ExecutionError(f"Invalid arguments for primitive {name!r}: {exc}") from exc
        if not isinstance(value, bytes):
            raise ExecutionError(f"Primitive {name!r} returned {type(value).__name__}, expected bytes")
        return value


def execute(
    program: CheckedAlgorithm,
    inputs: Mapping[str, bytes],
    primitives: Mapping[str, Primitive] | None = None,
) -> bytes:
    """Run a checked algorithm on byte-string inputs and return its output as bytes.

    Each input is decoded into its declared type (``[16][8]`` needs exactly
    16 bytes, ``[32]`` needs 4 bytes, big-endian) and the result is encoded
    back to bytes the same way.
    """
    expected_names, provided_names = set(program.input_types), set(inputs)
    if expected_names != provided_names:
        details = []
        if missing := sorted(expected_names - provided_names):
            details.append(f"missing inputs: {', '.join(missing)}")
        if extra := sorted(provided_names - expected_names):
            details.append(f"unexpected inputs: {', '.join(extra)}")
        raise ExecutionError("; ".join(details))

    env: dict[str, Value] = {}
    for name, input_type in program.input_types.items():
        if not isinstance(inputs[name], bytes):
            raise ExecutionError(f"Input {name!r} must be bytes")
        env[name] = decode(inputs[name], input_type, f"Input {name!r}")

    registry = dict(DEFAULT_PRIMITIVES)
    if primitives:
        registry.update(primitives)
    result = _Interpreter(program, registry).run_body(program.ast.body, env)
    return encode(result, program.output_type)
