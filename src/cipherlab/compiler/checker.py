"""Semantic checker: scopes, name resolution and type checking.

Input is the module AST from the parser; output is a :class:`CheckedModule`:
the same AST plus

* a table giving the semantic type of every expression (and of every
  ``let``, assignment target, return, constant and parameter), and
* a table saying which function definition each call refers to.

Later stages (the translation to Python and the interpreter) read these tables
instead of recomputing anything.

A program can be syntactically valid and still be rejected here, for example
``x ^ y`` where ``x: [32]`` and ``y: [16]``.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from difflib import get_close_matches

from cipherlab.frontend.ast import (
    Algorithm, Assign, BinOp, BinOpKind, BytesLit, Call, ConstDecl, Expr, FnDef, For, If, Index, IntLit,
    Let, LetTuple, Module, NamedType, Node, Param, Return, SeqLit, SeqType, Slice, SliceFrom, Stmt,
    TupleType, TypeAlias, TypeExpr, UnOp, UnOpKind, Var, While,
)

from .types import (
    BIT, BUILTIN_TYPES, BYTE, BYTES, INTEGER, SeqT, TupleT, Type, bit_size, is_bitwise, is_byte_seq,
    is_bytes_like, is_numeric, is_word, unify,
)


class CompileError(ValueError):
    pass


BUILTIN_FUNCTIONS = frozenset({"join", "split", "join_le", "split_le", "reverse", "zero"})

# Primitives every program can use, with the result sizes the checker knows.
# Custom primitives (Bytes in, Bytes out) must be named when compiling; a call
# to any other name is an error.
FIXED_DIGESTS = {"sha3_256": 32, "sha3_512": 64}
XOFS = frozenset({"shake128", "shake256"})

RESERVED_WORDS = frozenset({
    "algorithm", "kind", "parameter_set", "input", "output", "type", "fn", "const",
    "let", "for", "while", "in", "if", "else", "return",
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
    """One type-checked algorithm of a module."""

    ast: Algorithm
    input_types: dict[str, Type]
    outputs: tuple[tuple[str, Type], ...]

    @property
    def name(self) -> str:
        return self.ast.name

    @property
    def kind(self) -> str:
        return self.ast.kind or ""

    @property
    def parameter_set(self) -> str:
        return self.ast.parameter_set or ""

    @property
    def result_type(self) -> Type:
        """What the final ``return`` produces: the output type, or a tuple of them."""
        if len(self.outputs) == 1:
            return self.outputs[0][1]
        return TupleT(tuple(t for _, t in self.outputs))


@dataclass(frozen=True)
class CheckedModule:
    """A type-checked source file, ready to execute or lower to IR."""

    ast: Module
    types: dict[Node, Type]
    call_targets: dict[Call, FnDef]
    algorithms: dict[str, CheckedAlgorithm]
    # For later stages to keep what they derive from this module, such as generated code.
    cache: dict[str, object] = field(default_factory=dict, compare=False, repr=False)

    def algorithm(self, name: str | None = None) -> CheckedAlgorithm:
        """The algorithm called ``name``; the name may be omitted when there is only one."""
        if name is None:
            if len(self.algorithms) == 1:
                return next(iter(self.algorithms.values()))
            raise CompileError("This program has several algorithms; choose one of: "
                               + ", ".join(self.algorithms))
        try:
            return self.algorithms[name]
        except KeyError:
            raise CompileError(f"No algorithm named {name!r}; choose one of: "
                               + ", ".join(self.algorithms)) from None


@dataclass
class _VarInfo:
    type: Type
    role: str           # "input", "output", "variable", "parameter", "loop variable", "constant"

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


def _needs_context(expr: Expr) -> bool:
    """Expressions whose type comes from their surroundings (``1``, ``[...]``, ``split(...)``)."""
    if isinstance(expr, IntLit):
        return expr.width is None
    if isinstance(expr, SeqLit):
        return True
    if isinstance(expr, Call):
        return expr.func in ("split", "split_le", "zero")
    if isinstance(expr, UnOp):
        return _needs_context(expr.operand)
    return False


class _Checker:
    def __init__(self, module: Module, primitives: Iterable[str] = ()):
        self.module = module
        self.custom_primitives = frozenset(primitives)
        self.types: dict[Node, Type] = {}
        self.call_targets: dict[Call, FnDef] = {}
        self.aliases: dict[str, Type] = {}
        self.functions: dict[str, tuple[FnDef, FunctionSig]] = {}
        # Every function name visible somewhere, to tell "defined later" apart from "undefined".
        self.declared_functions = {item.name for item in module.items if isinstance(item, FnDef)}
        self.const_values: dict[str, int] = {}
        self.module_scope = _Scope()

    # ------------------------------------------------------------ program --

    def check(self) -> CheckedModule:
        algorithms: dict[str, CheckedAlgorithm] = {}
        for item in self.module.items:
            if isinstance(item, TypeAlias):
                self._define_alias(item)
            elif isinstance(item, ConstDecl):
                self._check_const(item)
            elif isinstance(item, FnDef):
                self._check_function(item)
            elif isinstance(item, Algorithm):
                if item.name in algorithms:
                    raise _error(f"Algorithm {item.name!r} is already defined", item)
                algorithms[item.name] = self._check_algorithm(item)
        if not algorithms:
            raise _error("A program needs at least one algorithm", self.module)
        return CheckedModule(self.module, self.types, self.call_targets, algorithms)

    def _define_alias(self, alias: TypeAlias) -> None:
        self._check_name(alias.name, alias, "type")
        if alias.name in BUILTIN_TYPES or alias.name in self.aliases:
            raise _error(f"Type {alias.name!r} is already defined", alias)
        self.aliases[alias.name] = self._resolve(alias.type)

    def _check_const(self, const: ConstDecl) -> None:
        declared = self._resolve(const.declared_type) if const.declared_type is not None else None
        value_type = self._infer(const.value, self.module_scope, declared)
        if declared is not None:
            self._check_assignable(value_type, declared, const.value, f"The constant {const.name!r}")
        const_type = declared or value_type
        self._reject_tuple(const_type, const.value, "A constant")
        self._declare(self.module_scope, const.name, const, const_type, "constant")
        value = self._const_int(const.value)
        if value is not None and is_numeric(const_type):
            self.const_values[const.name] = value

    def _check_algorithm(self, alg: Algorithm) -> CheckedAlgorithm:
        # Algorithm-local types and functions are visible only inside this algorithm.
        saved = dict(self.aliases), dict(self.functions), set(self.declared_functions)
        self.declared_functions |= {fn.name for fn in alg.functions}
        try:
            self._check_metadata(alg)
            for alias in alg.type_aliases:
                self._define_alias(alias)

            scope = self.module_scope.child()
            input_types: dict[str, Type] = {}
            for param in alg.inputs:
                input_types[param.name] = self._declare(
                    scope, param.name, param, self._io_type(param, "input"), "input")
            if not alg.outputs:
                raise _error(f"Algorithm {alg.name!r} needs at least one output", alg)
            outputs = tuple(
                (param.name, self._declare(scope, param.name, param, self._io_type(param, "output"), "output"))
                for param in alg.outputs
            )

            for fn in alg.functions:
                self._check_function(fn)

            checked = CheckedAlgorithm(alg, input_types, outputs)
            self._check_body(alg.body, scope, checked.result_type, f"Algorithm {alg.name!r}", alg)
            return checked
        finally:
            self.aliases, self.functions, self.declared_functions = saved

    def _check_metadata(self, alg: Algorithm) -> None:
        seen: set[str] = set()
        for entry in alg.metadata:
            if entry.key in seen:
                raise _error(f"{entry.key!r} may be declared only once", entry)
            if not entry.value:
                raise _error(f"{entry.key!r} must not be empty", entry)
            seen.add(entry.key)
        if any(key not in seen for key in REQUIRED_METADATA):
            raise _error("Each algorithm needs 'kind' and 'parameter_set' declarations", alg)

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
        # A function sees module constants and its own parameters, nothing else.
        scope = self.module_scope.child()
        params = tuple(
            (p.name, self._declare(scope, p.name, p, self._resolve(p.type), "parameter")) for p in fn.params
        )
        result = self._resolve(fn.return_type, allow_tuple=True)
        self._check_body(fn.body, scope, result, f"Function {fn.name!r}", fn)
        # Registered only after its body is checked, so a function cannot call itself.
        self.functions[fn.name] = (fn, FunctionSig(params, result))

    # -------------------------------------------------------------- types --

    def _resolve(self, type_expr: TypeExpr, allow_tuple: bool = False) -> Type:
        if isinstance(type_expr, NamedType):
            if type_expr.name in self.aliases:
                return self.aliases[type_expr.name]
            if type_expr.name in BUILTIN_TYPES:
                return BUILTIN_TYPES[type_expr.name]
            raise _error(f"Unknown type {type_expr.name!r}", type_expr)
        if isinstance(type_expr, TupleType):
            if not allow_tuple:
                raise _error("Tuple types are only allowed as a function's return type", type_expr)
            return TupleT(tuple(self._resolve(elem) for elem in type_expr.elems))
        assert isinstance(type_expr, SeqType)
        length = type_expr.length
        if isinstance(length, str):
            if length not in self.const_values:
                raise _error(f"The size {length!r} must be an integer constant", type_expr)
            length = self.const_values[length]
        elem = BIT if type_expr.elem is None else self._resolve(type_expr.elem)
        if length <= 0:
            raise _error("Sequence length must be positive", type_expr)
        if bit_size(elem) is None:
            raise _error(f"Sequence elements must have a fixed size, not {elem}", type_expr)
        return SeqT(length, elem)

    def _check_assignable(self, src: Type, dst: Type, node: Node, what: str) -> None:
        if unify(src, dst) == dst:
            return
        # Byte strings convert to and from fixed-size byte sequences; the length is checked at run time.
        if (src == BYTES and is_byte_seq(dst)) or (is_byte_seq(src) and dst == BYTES):
            return
        raise _error(f"{what} expects {dst}, got {src}", node)

    def _reject_tuple(self, t: Type, node: Node, what: str) -> None:
        if isinstance(t, TupleT):
            raise _error(f"{what} cannot hold several values {t}; unpack them with let (a, b) = ...", node)

    def _const_int(self, expr: Expr) -> int | None:
        """Value of a compile-time constant integer expression, else ``None``."""
        if isinstance(expr, IntLit):
            return expr.value
        if isinstance(expr, Var):
            return self.const_values.get(expr.name)
        if isinstance(expr, UnOp) and expr.op is UnOpKind.NEG:
            inner = self._const_int(expr.operand)
            return None if inner is None else -inner
        if isinstance(expr, BinOp) and expr.op in (BinOpKind.ADD, BinOpKind.SUB, BinOpKind.MUL, BinOpKind.DIV):
            left, right = self._const_int(expr.left), self._const_int(expr.right)
            if left is None or right is None or (expr.op is BinOpKind.DIV and right == 0):
                return None
            return {
                BinOpKind.ADD: lambda: left + right, BinOpKind.SUB: lambda: left - right,
                BinOpKind.MUL: lambda: left * right, BinOpKind.DIV: lambda: left // right,
            }[expr.op]()
        return None

    # --------------------------------------------------------- statements --

    def _check_name(self, name: str, node: Node, what: str) -> None:
        if name in RESERVED_WORDS:
            raise _error(f"{name!r} is a reserved word and cannot be used as a {what} name", node)

    def _declare(self, scope: _Scope, name: str, node: Node, t: Type, role: str) -> Type:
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
        self._check_return(body[-1], scope, result)

    def _check_return(self, ret: Return, scope: _Scope, result: Type) -> None:
        values = ret.values
        if isinstance(result, TupleT) and len(values) > 1:
            if len(values) != len(result.elems):
                raise _error(f"Expected {len(result.elems)} return values, got {len(values)}", ret)
            for value, elem in zip(values, result.elems):
                self._check_assignable(self._infer(value, scope, elem), elem, value, "The return value")
        elif len(values) == 1:
            self._check_assignable(self._infer(values[0], scope, result), result, ret, "The return value")
        else:
            raise _error(f"Expected 1 return value, got {len(values)}", ret)
        self.types[ret] = result

    def _check_block(self, body: tuple[Stmt, ...], scope: _Scope) -> None:
        inner = scope.child()
        for stmt in body:
            self._check_stmt(stmt, inner)

    def _check_condition(self, cond: Expr, scope: _Scope, keyword: str) -> None:
        t = self._infer(cond, scope)
        if t != BIT:
            raise _error(f"The condition of {keyword!r} must be a Bit (a comparison), got {t}", cond)

    def _check_stmt(self, stmt: Stmt, scope: _Scope) -> None:
        if isinstance(stmt, Let):
            declared = self._resolve(stmt.declared_type) if stmt.declared_type is not None else None
            value_type = self._infer(stmt.value, scope, declared)
            if declared is not None:
                self._check_assignable(value_type, declared, stmt.value, f"The declaration of {stmt.name!r}")
            self._reject_tuple(value_type, stmt.value, f"The variable {stmt.name!r}")
            self._declare(scope, stmt.name, stmt, declared or value_type, "variable")

        elif isinstance(stmt, LetTuple):
            t = self._infer(stmt.value, scope)
            if not isinstance(t, TupleT):
                raise _error(f"let ({', '.join(stmt.names)}) needs a function call that returns "
                             f"several values, got {t}", stmt.value)
            if len(t.elems) != len(stmt.names):
                raise _error(f"Cannot unpack {len(t.elems)} values into {len(stmt.names)} names", stmt)
            for name, elem in zip(stmt.names, t.elems):
                self._declare(scope, name, stmt, elem, "variable")
            self.types[stmt] = t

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
                if self._const_int(bound) is None:
                    raise _error("Loop bounds must be constant integers", bound)
                self._infer(bound, scope)
            body_scope = scope.child()
            self._declare(body_scope, stmt.var, stmt, INTEGER, "loop variable")
            self._check_block(stmt.body, body_scope)

        elif isinstance(stmt, While):
            self._check_condition(stmt.cond, scope, "while")
            self._check_block(stmt.body, scope)

        elif isinstance(stmt, If):
            self._check_condition(stmt.cond, scope, "if")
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
            self._check_index_type(self._infer(expr.index, scope), expr.index)
            if target == BYTES:
                return BYTE
            if not isinstance(target, SeqT):
                raise _error(f"Cannot index a value of type {target}", expr)
            position = self._const_int(expr.index)
            if position is not None and not 0 <= position < target.length:
                raise _error(f"Index {position} is out of range for {target}", expr.index)
            return target.elem

        if isinstance(expr, Slice):
            target = self._infer(expr.target, scope)
            start, end = self._const_int(expr.start), self._const_int(expr.end)
            if start is None or end is None:
                raise _error("Slice bounds must be constant integers; "
                             "use x[start +: length] when the start varies", expr)
            self._infer(expr.start, scope)
            self._infer(expr.end, scope)
            elem, length = self._slice_parts(target, expr)
            if not 0 <= start < end or (length is not None and end > length):
                raise _error(f"Slice [{start} .. {end}] is out of range for {target}", expr)
            return SeqT(end - start, elem)

        if isinstance(expr, SliceFrom):
            target = self._infer(expr.target, scope)
            self._check_index_type(self._infer(expr.start, scope), expr.start)
            self._infer(expr.length, scope)
            count = self._const_int(expr.length)
            if count is None or count <= 0:
                raise _error("The length in x[start +: length] must be a positive integer constant", expr.length)
            elem, length = self._slice_parts(target, expr)
            start = self._const_int(expr.start)
            if length is not None and (count > length or (start is not None and not 0 <= start <= length - count)):
                raise _error(f"Slice [{start if start is not None else '?'} +: {count}] is out of range "
                             f"for {target}", expr)
            return SeqT(count, elem)

        raise _error(f"Unsupported expression {type(expr).__name__}", expr)  # pragma: no cover

    def _check_index_type(self, t: Type, node: Node) -> None:
        if not is_numeric(t):
            raise _error(f"An index must be a number, got {t}", node)

    def _slice_parts(self, target: Type, node: Node) -> tuple[Type, int | None]:
        """Element type and (if known) length of something being sliced."""
        if target == BYTES:
            return BYTE, None
        if isinstance(target, SeqT):
            return target.elem, target.length
        raise _error(f"Cannot slice a value of type {target}", node)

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

    # -------------------------------------------------------------- calls --

    def _expect_args(self, expr: Call, count: int) -> None:
        if len(expr.args) != count:
            raise _error(f"{expr.func} expects {count} argument(s), got {len(expr.args)}", expr)

    def _infer_call(self, expr: Call, scope: _Scope, expected: Type | None) -> Type:
        name, args = expr.func, expr.args

        if name in ("join", "join_le"):
            self._expect_args(expr, 1)
            t = self._infer(args[0], scope)
            if not (isinstance(t, SeqT) and isinstance(t.elem, SeqT)) or bit_size(t) is None:
                raise _error(f"{name} expects a sequence of fixed-size sequences such as [4][8], got {t}", expr)
            return SeqT(t.length * t.elem.length, t.elem.elem)

        if name in ("split", "split_le"):
            self._expect_args(expr, 1)
            if not (isinstance(expected, SeqT) and isinstance(expected.elem, SeqT)):
                raise _error(f"{name} needs a known result type; use it where one is declared, "
                             f"e.g. let w: [4][32] = {name}(x)", expr)
            flat = SeqT(expected.length * expected.elem.length, expected.elem.elem)
            t = self._infer(args[0], scope, flat)
            if t == BYTES and name == "split_le":
                raise _error("split_le needs a fixed-size argument; convert Bytes first, "
                             "e.g. let b: [32][8] = m", expr)
            if t != BYTES and unify(t, flat) != flat:
                raise _error(f"{name} cannot turn {t} into {expected}", expr)
            return expected

        if name == "zero":
            self._expect_args(expr, 0)
            if expected is None or bit_size(expected) is None:
                raise _error("zero() needs a known fixed-size type; use it where one is declared, "
                             "e.g. let p: [256][16] = zero()", expr)
            return expected

        if name == "reverse":
            self._expect_args(expr, 1)
            t = self._infer(args[0], scope, expected)
            if not isinstance(t, SeqT):
                raise _error(f"reverse expects a sequence, got {t}", expr)
            return t

        if name in self.functions:
            fn, sig = self.functions[name]
            if len(args) != len(sig.params):
                raise _error(f"Function {name!r} expects {len(sig.params)} argument(s), got {len(args)}", expr)
            for arg, (param_name, param_type) in zip(args, sig.params):
                arg_type = self._infer(arg, scope, param_type)
                self._check_assignable(arg_type, param_type, arg, f"Parameter {param_name!r} of {name!r}")
            self.call_targets[expr] = fn
            return sig.result

        if name in self.declared_functions:
            raise _error(f"Function {name!r} is used before it is defined; a function can only call "
                         "functions defined above it", expr)

        primitives = self.custom_primitives | FIXED_DIGESTS.keys() | XOFS
        if name in primitives:
            return self._infer_primitive(expr, scope)

        similar = get_close_matches(name, sorted(primitives | BUILTIN_FUNCTIONS | self.functions.keys()), n=1)
        hint = f"; did you mean {similar[0]!r}?" if similar else ""
        raise _error(f"Unknown function {name!r}{hint}", expr)

    def _infer_primitive(self, expr: Call, scope: _Scope) -> Type:
        """Primitives are implemented by the runtime registry (e.g. hashlib)."""
        name, args = expr.func, expr.args

        def bytes_arg(position: int) -> None:
            t = self._infer(args[position], scope)
            if not is_bytes_like(t):
                raise _error(f"Argument {position + 1} of primitive {name!r} must be Bytes or [n][8], got {t}",
                             args[position])

        if name in FIXED_DIGESTS:
            self._expect_args(expr, 1)
            bytes_arg(0)
            return SeqT(FIXED_DIGESTS[name], BYTE)

        if name in XOFS:
            self._expect_args(expr, 2)
            bytes_arg(0)
            length_type = self._infer(args[1], scope)
            if not is_numeric(length_type):
                raise _error(f"The output length of {name!r} must be a number, got {length_type}", args[1])
            length = self._const_int(args[1])
            if length is None:
                return BYTES                    # length known only at run time
            if length <= 0:
                raise _error(f"The output length of {name!r} must be positive", args[1])
            return SeqT(length, BYTE)

        for position, arg in enumerate(args):
            t = self._infer(arg, scope)
            if not (is_bytes_like(t) or is_numeric(t)):
                raise _error(f"Argument {position + 1} of primitive {name!r} must be Bytes, [n][8] "
                             f"or a number, got {t}", arg)
        return BYTES


def check(module: Module, primitives: Iterable[str] = ()) -> CheckedModule:
    """Run the semantic checks on a parsed module.

    ``primitives`` names the custom primitives the program may call.
    """
    return _Checker(module, primitives).check()
