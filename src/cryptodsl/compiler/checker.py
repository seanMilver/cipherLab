"""Semantic checker: scopes, name resolution and type checking.

Input is the AST from the parser; output is a :class:`CheckedAlgorithm`, the
same AST plus a table giving the semantic type of every expression (and of
every ``let``, assignment target, return and parameter). Later stages (the
runtime today, the IR lowering later) read types from that table instead of
recomputing them.

A program can be syntactically valid and still be rejected here, for example
``x ^ y`` where ``x: [32]`` and ``y: [16]``.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from cryptodsl.frontend.ast import (
    Algorithm, Assign, BinOp, BinOpKind, BytesLit, Call, Expr, FnDef, For, If, Index, IntLit, Let,
    NamedType, Node, Param, Return, SeqLit, SeqType, Slice, Stmt, TypeExpr, UnOp, UnOpKind, Var,
)

from .types import (
    BIT, BUILTIN_TYPES, BYTE, BYTES, INTEGER, SeqT, Type, bit_size, is_bitwise, is_byte_seq,
    is_bytes_like, is_numeric, is_word, unify,
)


class CompileError(ValueError):
    pass


BUILTIN_FUNCTIONS = frozenset({"join", "split"})
RESERVED_WORDS = frozenset({
    "algorithm", "kind", "parameter_set", "input", "output", "type", "fn",
    "let", "for", "in", "if", "else", "return",
})
REQUIRED_METADATA = ("kind", "parameter_set")

_BITWISE = {BinOpKind.OR, BinOpKind.XOR, BinOpKind.AND}
_ARITH = {BinOpKind.ADD, BinOpKind.SUB, BinOpKind.MUL, BinOpKind.DIV, BinOpKind.MOD}
_SHIFT = {BinOpKind.SHL, BinOpKind.SHR, BinOpKind.ROTL, BinOpKind.ROTR}
_EQUALITY = {BinOpKind.EQ, BinOpKind.NE}
_ORDER = {BinOpKind.LT, BinOpKind.LE, BinOpKind.GT, BinOpKind.GE}


def _error(message: str, node: Node | None = None) -> CompileError:
    if node is not None and node.span is not None:
        message = f"{message} at {node.span}"
    return CompileError(message)


@dataclass(frozen=True)
class FunctionSig:
    params: tuple[tuple[str, Type], ...]
    result: Type


@dataclass(frozen=True)
class CheckedAlgorithm:
    """A type-checked algorithm, ready to execute or lower to IR."""

    ast: Algorithm
    types: dict[Node, Type]
    input_types: dict[str, Type]
    output_name: str
    output_type: Type
    functions: dict[str, FunctionSig]

    @property
    def name(self) -> str:
        return self.ast.name

    @property
    def kind(self) -> str:
        return self.ast.kind or ""

    @property
    def parameter_set(self) -> str:
        return self.ast.parameter_set or ""


@dataclass
class _VarInfo:
    type: Type
    role: str           # "input", "output", "variable", "parameter", "loop variable"

    @property
    def mutable(self) -> bool:
        return self.role in ("variable", "parameter")


@dataclass
class _Scope:
    parent: _Scope | None = None
    names: dict[str, _VarInfo] = field(default_factory=dict)

    def lookup(self, name: str) -> _VarInfo | None:
        scope: _Scope | None = self
        while scope is not None:
            if name in scope.names:
                return scope.names[name]
            scope = scope.parent
        return None

    def child(self) -> _Scope:
        return _Scope(self)


def _const_int(expr: Expr) -> int | None:
    """Value of a compile-time constant integer expression, else ``None``."""
    if isinstance(expr, IntLit):
        return expr.value
    if isinstance(expr, UnOp) and expr.op is UnOpKind.NEG:
        inner = _const_int(expr.operand)
        return None if inner is None else -inner
    if isinstance(expr, BinOp) and expr.op in (BinOpKind.ADD, BinOpKind.SUB, BinOpKind.MUL):
        left, right = _const_int(expr.left), _const_int(expr.right)
        if left is None or right is None:
            return None
        return {BinOpKind.ADD: left + right, BinOpKind.SUB: left - right, BinOpKind.MUL: left * right}[expr.op]
    return None


def _needs_context(expr: Expr) -> bool:
    """Expressions whose type comes from their surroundings (``1``, ``[...]``, ``split(...)``)."""
    if isinstance(expr, IntLit):
        return expr.width is None
    if isinstance(expr, SeqLit):
        return True
    if isinstance(expr, Call):
        return expr.func == "split"
    if isinstance(expr, UnOp):
        return _needs_context(expr.operand)
    return False


class _Checker:
    def __init__(self, algorithm: Algorithm):
        self.alg = algorithm
        self.types: dict[Node, Type] = {}
        self.aliases: dict[str, Type] = {}
        self.functions: dict[str, FunctionSig] = {}
        self.declared_functions = {fn.name for fn in algorithm.functions}

    # ------------------------------------------------------------ program --

    def check(self) -> CheckedAlgorithm:
        alg = self.alg
        self._check_metadata()
        for alias in alg.type_aliases:
            self._check_name(alias.name, alias, "type")
            if alias.name in BUILTIN_TYPES or alias.name in self.aliases:
                raise _error(f"Type {alias.name!r} is already defined", alias)
            self.aliases[alias.name] = self._resolve(alias.type)

        top = _Scope()
        input_types: dict[str, Type] = {}
        for param in alg.inputs:
            input_types[param.name] = self._declare(top, param, self._io_type(param, "input"), "input")

        if len(alg.outputs) != 1:
            raise _error("CryptoDSL supports exactly one declared output", alg)
        output = alg.outputs[0]
        output_type = self._declare(top, output, self._io_type(output, "output"), "output")

        for fn in alg.functions:
            self._check_function(fn)

        self._check_body(alg.body, top, output_type, f"Algorithm {alg.name!r}", alg)
        return CheckedAlgorithm(alg, self.types, input_types, output.name, output_type, dict(self.functions))

    def _check_metadata(self) -> None:
        seen: set[str] = set()
        for entry in self.alg.metadata:
            if entry.key in seen:
                raise _error(f"{entry.key!r} may be declared only once", entry)
            if not entry.value:
                raise _error(f"{entry.key!r} must not be empty", entry)
            seen.add(entry.key)
        missing = [key for key in REQUIRED_METADATA if key not in seen]
        if missing:
            raise _error("Each algorithm needs 'kind' and 'parameter_set' declarations", self.alg)

    def _io_type(self, param: Param, role: str) -> Type:
        t = self._resolve(param.type)
        if t != BYTES and (bit_size(t) is None or bit_size(t) % 8):
            raise _error(f"The {role} {param.name!r} has type {t}; inputs and outputs must be Bytes "
                         "or a fixed-size type that is a whole number of bytes", param)
        return t

    def _check_function(self, fn: FnDef) -> None:
        self._check_name(fn.name, fn, "function")
        if fn.name in BUILTIN_FUNCTIONS or fn.name in self.functions:
            raise _error(f"Function {fn.name!r} is already defined", fn)
        scope = _Scope()
        params = tuple((p.name, self._declare(scope, p, self._resolve(p.type), "parameter")) for p in fn.params)
        result = self._resolve(fn.return_type)
        self._check_body(fn.body, scope, result, f"Function {fn.name!r}", fn)
        # Registered only after its body is checked, so a function cannot call itself.
        self.functions[fn.name] = FunctionSig(params, result)

    # -------------------------------------------------------------- types --

    def _resolve(self, type_expr: TypeExpr) -> Type:
        if isinstance(type_expr, NamedType):
            if type_expr.name in self.aliases:
                return self.aliases[type_expr.name]
            if type_expr.name in BUILTIN_TYPES:
                return BUILTIN_TYPES[type_expr.name]
            raise _error(f"Unknown type {type_expr.name!r}", type_expr)
        assert isinstance(type_expr, SeqType)
        elem = BIT if type_expr.elem is None else self._resolve(type_expr.elem)
        if type_expr.length <= 0:
            raise _error("Sequence length must be positive", type_expr)
        if bit_size(elem) is None:
            raise _error(f"Sequence elements must have a fixed size, not {elem}", type_expr)
        return SeqT(type_expr.length, elem)

    def _check_assignable(self, src: Type, dst: Type, node: Node, what: str) -> None:
        if unify(src, dst) == dst:
            return
        # Byte strings convert to and from fixed-size byte sequences; the length is checked at run time.
        if (src == BYTES and is_byte_seq(dst)) or (is_byte_seq(src) and dst == BYTES):
            return
        raise _error(f"{what} expects {dst}, got {src}", node)

    # --------------------------------------------------------- statements --

    def _check_name(self, name: str, node: Node, what: str) -> None:
        if name in RESERVED_WORDS:
            raise _error(f"{name!r} is a reserved word and cannot be used as a {what} name", node)

    def _declare(self, scope: _Scope, node: Node, t: Type, role: str) -> Type:
        name = node.name if not isinstance(node, For) else node.var
        self._check_name(name, node, role)
        if scope.lookup(name) is not None:
            raise _error(f"Duplicate declaration for {name!r}", node)
        scope.names[name] = _VarInfo(t, role)
        self.types[node] = t
        return t

    def _check_body(self, body: tuple[Stmt, ...], scope: _Scope, result: Type, owner: str, node: Node) -> None:
        if not body or not isinstance(body[-1], Return):
            raise _error(f"{owner} must end with a return statement", node)
        for stmt in body[:-1]:
            self._check_stmt(stmt, scope)
        ret = body[-1]
        self._check_assignable(self._infer(ret.value, scope, result), result, ret, "The return value")
        self.types[ret] = result

    def _check_block(self, body: tuple[Stmt, ...], scope: _Scope) -> None:
        inner = scope.child()
        for stmt in body:
            self._check_stmt(stmt, inner)

    def _check_stmt(self, stmt: Stmt, scope: _Scope) -> None:
        if isinstance(stmt, Let):
            declared = self._resolve(stmt.declared_type) if stmt.declared_type is not None else None
            value_type = self._infer(stmt.value, scope, declared)
            if declared is not None:
                self._check_assignable(value_type, declared, stmt.value, f"The declaration of {stmt.name!r}")
            self._declare(scope, stmt, declared or value_type, "variable")

        elif isinstance(stmt, Assign):
            root = stmt.target
            while isinstance(root, Index):
                root = root.target
            if not isinstance(root, Var):
                raise _error("Only a variable or an indexed variable can be assigned to", stmt.target)
            info = scope.lookup(root.name)
            if info is None:
                raise _error(f"Unknown value {root.name!r}", root)
            if not info.mutable:
                raise _error(f"Cannot assign to {info.role} {root.name!r}", stmt)
            target_type = self._infer(stmt.target, scope)
            value_type = self._infer(stmt.value, scope, target_type)
            self._check_assignable(value_type, target_type, stmt.value, "The assignment")
            self.types[stmt] = target_type

        elif isinstance(stmt, For):
            for bound in (stmt.start, stmt.end):
                if _const_int(bound) is None:
                    raise _error("Loop bounds must be constant integers", bound)
                self._infer(bound, scope)
            body_scope = scope.child()
            self._declare(body_scope, stmt, INTEGER, "loop variable")
            self._check_block(stmt.body, body_scope)

        elif isinstance(stmt, If):
            cond_type = self._infer(stmt.cond, scope)
            if cond_type != BIT:
                raise _error(f"The condition of 'if' must be a Bit (a comparison), got {cond_type}", stmt.cond)
            self._check_block(stmt.then_body, scope)
            self._check_block(stmt.else_body, scope)

        elif isinstance(stmt, Return):
            raise _error("'return' is only allowed as the last statement of an algorithm or function", stmt)

        else:  # pragma: no cover - the parser produces no other statements
            raise _error(f"Unsupported statement {type(stmt).__name__}", stmt)

    # -------------------------------------------------------- expressions --

    def _infer(self, expr: Expr, scope: _Scope, expected: Type | None = None) -> Type:
        """Type of ``expr``, recorded in ``self.types``.

        ``expected`` is the type the context wants, if known. Literals and
        ``split`` use it to pick their type; everything else ignores it and
        the caller checks compatibility afterwards.
        """
        t = self._infer_inner(expr, scope, expected)
        self.types[expr] = t
        return t

    def _infer_inner(self, expr: Expr, scope: _Scope, expected: Type | None) -> Type:
        if isinstance(expr, IntLit):
            if expr.width is not None:
                return SeqT(expr.width, BIT)
            if expected is not None and is_word(expected):
                if expr.value >= 2 ** expected.length:
                    raise _error(f"Literal {expr.value} does not fit in {expected}", expr)
                return expected
            return INTEGER

        if isinstance(expr, BytesLit):
            return SeqT(len(expr.value), BYTE)

        if isinstance(expr, Var):
            info = scope.lookup(expr.name)
            if info is None:
                raise _error(f"Unknown value {expr.name!r}", expr)
            if info.role == "output":
                raise _error(f"The output {expr.name!r} has no value to read; return the result instead", expr)
            return info.type

        if isinstance(expr, SeqLit):
            return self._infer_seq_lit(expr, scope, expected)

        if isinstance(expr, UnOp):
            t = self._infer(expr.operand, scope, expected)
            if expr.op is UnOpKind.NOT and not is_bitwise(t):
                raise _error(f"'~' needs a Bit or a fixed-width bit sequence, got {t}", expr)
            if expr.op is UnOpKind.NEG and not is_numeric(t):
                raise _error(f"Unary '-' needs a number, got {t}", expr)
            return t

        if isinstance(expr, BinOp):
            return self._infer_binop(expr, scope, expected)

        if isinstance(expr, Call):
            return self._infer_call(expr, scope, expected)

        if isinstance(expr, Index):
            target = self._infer(expr.target, scope)
            index = self._infer(expr.index, scope)
            if not is_numeric(index):
                raise _error(f"An index must be a number, got {index}", expr.index)
            if target == BYTES:
                return BYTE
            if not isinstance(target, SeqT):
                raise _error(f"Cannot index a value of type {target}", expr)
            position = _const_int(expr.index)
            if position is not None and not 0 <= position < target.length:
                raise _error(f"Index {position} is out of range for {target}", expr.index)
            return target.elem

        if isinstance(expr, Slice):
            target = self._infer(expr.target, scope)
            start, end = _const_int(expr.start), _const_int(expr.end)
            if start is None or end is None:
                raise _error("Slice bounds must be constant integers", expr)
            self._infer(expr.start, scope)
            self._infer(expr.end, scope)
            if target == BYTES:
                elem, length = BYTE, None
            elif isinstance(target, SeqT):
                elem, length = target.elem, target.length
            else:
                raise _error(f"Cannot slice a value of type {target}", expr)
            if not 0 <= start < end or (length is not None and end > length):
                raise _error(f"Slice [{start} .. {end}] is out of range for {target}", expr)
            return SeqT(end - start, elem)

        raise _error(f"Unsupported expression {type(expr).__name__}", expr)  # pragma: no cover

    def _infer_seq_lit(self, expr: SeqLit, scope: _Scope, expected: Type | None) -> Type:
        if not expr.items:
            raise _error("Empty sequence literals are not supported", expr)
        elem_expected = expected.elem if isinstance(expected, SeqT) else None
        item_types = [self._infer(item, scope, elem_expected) for item in expr.items]
        elem = item_types[0]
        for item, t in zip(expr.items[1:], item_types[1:]):
            common = unify(elem, t)
            if common is None:
                raise _error(f"Sequence elements must all have the same type, got {elem} and {t}", item)
            elem = common
        if any(t != elem for t in item_types):          # e.g. [1, 0xff]: re-type the 1 as [8]
            for item in expr.items:
                self._infer(item, scope, elem)
        return SeqT(len(expr.items), elem)

    def _infer_pair(self, left: Expr, right: Expr, scope: _Scope, expected: Type | None) -> tuple[Type, Type]:
        """Infer two operands that must end up with the same type.

        The side whose type does not depend on context is inferred first, so
        in ``1 + x`` and ``x + 1`` the literal takes the type of ``x``.
        """
        if _needs_context(left) and not _needs_context(right):
            right_type = self._infer(right, scope, expected)
            return self._infer(left, scope, right_type), right_type
        left_type = self._infer(left, scope, expected)
        right_type = self._infer(right, scope, left_type)
        common = unify(left_type, right_type)
        if common is not None and common != left_type:
            left_type = self._infer(left, scope, common)
        return left_type, right_type

    def _infer_binop(self, expr: BinOp, scope: _Scope, expected: Type | None) -> Type:
        op = expr.op
        symbol = op.value

        if op in _SHIFT:
            value = self._infer(expr.left, scope, expected)
            amount = self._infer(expr.right, scope)
            if not is_word(value):
                raise _error(f"'{symbol}' needs a fixed-width word on the left, got {value}", expr.left)
            if not is_numeric(amount):
                raise _error(f"The amount of '{symbol}' must be a number, got {amount}", expr.right)
            return value

        if op is BinOpKind.CONCAT:
            left, right = self._infer(expr.left, scope), self._infer(expr.right, scope)
            if is_bytes_like(left) and is_bytes_like(right) and BYTES in (left, right):
                return BYTES
            if not (isinstance(left, SeqT) and isinstance(right, SeqT)):
                raise _error(f"'++' joins two sequences, got {left} and {right}", expr)
            elem = unify(left.elem, right.elem)
            if elem is None:
                raise _error(f"'++' needs sequences of the same element type, got {left} and {right}", expr)
            if left.elem != elem:
                self._infer(expr.left, scope, SeqT(left.length, elem))
            if right.elem != elem:
                self._infer(expr.right, scope, SeqT(right.length, elem))
            return SeqT(left.length + right.length, elem)

        is_comparison = op in _EQUALITY or op in _ORDER
        left, right = self._infer_pair(expr.left, expr.right, scope, None if is_comparison else expected)
        common = unify(left, right)
        if common is None:
            raise _error(f"Operands of '{symbol}' must have the same type, got {left} and {right}", expr)

        if op in _BITWISE:
            if not is_bitwise(common):
                hint = " (add a type annotation to give it a width)" if common == INTEGER else ""
                raise _error(f"'{symbol}' needs Bits or fixed-width bit sequences, got {common}{hint}", expr)
            return common
        if op in _ARITH:
            if not is_numeric(common):
                raise _error(f"'{symbol}' needs numbers (words or integers), got {common}", expr)
            return common
        if op in _ORDER and not is_numeric(common):
            raise _error(f"'{symbol}' compares numbers, got {common}", expr)
        return BIT

    def _infer_call(self, expr: Call, scope: _Scope, expected: Type | None) -> Type:
        name, args = expr.func, expr.args

        if name == "join":
            if len(args) != 1:
                raise _error("join expects 1 argument", expr)
            t = self._infer(args[0], scope)
            if not (isinstance(t, SeqT) and isinstance(t.elem, SeqT)) or bit_size(t) is None:
                raise _error(f"join expects a sequence of fixed-size sequences such as [4][8], got {t}", expr)
            return SeqT(t.length * t.elem.length, t.elem.elem)

        if name == "split":
            if len(args) != 1:
                raise _error("split expects 1 argument", expr)
            if not (isinstance(expected, SeqT) and isinstance(expected.elem, SeqT)):
                raise _error("split needs a known result type; use it where one is declared, "
                             "e.g. let w: [4][32] = split(x)", expr)
            flat = SeqT(expected.length * expected.elem.length, expected.elem.elem)
            t = self._infer(args[0], scope, flat)
            if t != BYTES and unify(t, flat) != flat:
                raise _error(f"split cannot turn {t} into {expected}", expr)
            return expected

        if name in self.functions:
            sig = self.functions[name]
            if len(args) != len(sig.params):
                raise _error(f"Function {name!r} expects {len(sig.params)} argument(s), got {len(args)}", expr)
            for arg, (param_name, param_type) in zip(args, sig.params):
                arg_type = self._infer(arg, scope, param_type)
                self._check_assignable(arg_type, param_type, arg, f"Parameter {param_name!r} of {name!r}")
            return sig.result

        if name in self.declared_functions:
            raise _error(f"Function {name!r} is used before it is defined; a function can only call "
                         "functions defined above it", expr)

        # Anything else is a primitive (for example sha3_256) resolved by the runtime registry.
        for position, arg in enumerate(args, start=1):
            t = self._infer(arg, scope)
            if not is_bytes_like(t):
                raise _error(f"Argument {position} of primitive {name!r} must be Bytes or [n][8], got {t}", arg)
        return BYTES


def check(algorithm: Algorithm) -> CheckedAlgorithm:
    """Run the semantic checks on a parsed algorithm."""
    return _Checker(algorithm).check()
