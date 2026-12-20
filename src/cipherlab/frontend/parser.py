"""Parser for cipherLab: Lark LALR(1) parse tree -> AST.

``grammar.lark`` defines the syntax. Lark builds an LALR(1) parser from it
(reading left to right with one token of lookahead) and produces a parse tree,
which :class:`ToAST` converts into the dataclasses in :mod:`.ast`.
"""

from __future__ import annotations

import json
from functools import lru_cache
from importlib.resources import files

from lark import Lark, Transformer, v_args
from lark.exceptions import UnexpectedCharacters, UnexpectedEOF, UnexpectedInput, UnexpectedToken, VisitError

from .ast import (
    Algorithm, Assign, BinOp, BinOpKind, BytesLit, Call, ConstDecl, FnDef, For, If, Index, IntLit, IODecl,
    Let, LetTuple, Meta, Module, NamedType, Param, Return, SeqLit, SeqType, Slice, SliceFrom, Span,
    TupleType, TypeAlias, UnOp, UnOpKind, Var, While,
)


class ParseError(ValueError):
    pass


def _span(meta) -> Span | None:
    if getattr(meta, "empty", True):
        return None
    return Span(meta.line, meta.column, meta.end_line, meta.end_column)


def _present(items) -> tuple:
    """Drop the ``None`` Lark inserts for an empty optional ``[...]`` group."""
    return tuple(item for item in items if item is not None)


@v_args(meta=True, inline=True)
class ToAST(Transformer):
    """Converts the Lark parse tree into AST nodes, bottom-up.

    Each method is named after a grammar rule (or its ``-> alias``) and
    receives that rule's already-transformed children.
    """

    # ----- literals and names -----
    def hex_lit(self, meta, tok):
        return IntLit(int(tok, 16), 4 * (len(tok) - 2), span=_span(meta))

    def bin_lit(self, meta, tok):
        return IntLit(int(tok, 2), len(tok) - 2, span=_span(meta))

    def dec_lit(self, meta, tok):
        return IntLit(int(tok), None, span=_span(meta))

    def bytes_lit(self, meta, tok):
        return BytesLit(bytes.fromhex(tok[2:-1]), span=_span(meta))

    def var(self, meta, name):
        return Var(str(name), span=_span(meta))

    def seq_lit(self, meta, *items):
        return SeqLit(_present(items), span=_span(meta))

    # ----- operators -----
    def binop(self, meta, left, op, right):
        return BinOp(BinOpKind(str(op)), left, right, span=_span(meta))

    def unop(self, meta, op, operand):
        return UnOp(UnOpKind(str(op)), operand, span=_span(meta))

    def call(self, meta, name, *args):
        return Call(str(name), _present(args), span=_span(meta))

    def index(self, meta, target, idx):
        return Index(target, idx, span=_span(meta))

    def slice(self, meta, target, start, end):
        return Slice(target, start, end, span=_span(meta))

    def slice_from(self, meta, target, start, length):
        return SliceFrom(target, start, length, span=_span(meta))

    # ----- types -----
    def named_type(self, meta, name):
        return NamedType(str(name), span=_span(meta))

    def seq_type(self, meta, length, elem=None):
        size = int(length) if length.type == "INT" else str(length)
        return SeqType(size, elem, span=_span(meta))

    def tuple_type(self, meta, *elems):
        return TupleType(tuple(elems), span=_span(meta))

    # ----- statements -----
    def block(self, meta, *stmts):
        return tuple(stmts)

    def let_stmt(self, meta, name, declared_type, value):
        return Let(str(name), declared_type, value, span=_span(meta))

    def let_tuple(self, meta, *parts):
        *names, value = parts
        return LetTuple(tuple(str(name) for name in names), value, span=_span(meta))

    def assign_stmt(self, meta, target, value):
        return Assign(target, value, span=_span(meta))

    def for_stmt(self, meta, var, start, end, body):
        return For(str(var), start, end, body, span=_span(meta))

    def while_stmt(self, meta, cond, body):
        return While(cond, body, span=_span(meta))

    def if_stmt(self, meta, cond, then_body, else_body):
        return If(cond, then_body, else_body or (), span=_span(meta))

    def return_stmt(self, meta, *values):
        return Return(tuple(values), span=_span(meta))

    # ----- declarations -----
    def const_decl(self, meta, name, declared_type, value):
        return ConstDecl(str(name), declared_type, value, span=_span(meta))

    def meta(self, meta, key, value):
        return Meta(str(key), json.loads(value), span=_span(meta))

    def io_decl(self, meta, direction, name, type_):
        return IODecl(str(direction), Param(str(name), type_, span=_span(meta)), span=_span(meta))

    def type_alias(self, meta, name, type_):
        return TypeAlias(str(name), type_, span=_span(meta))

    def param(self, meta, name, type_):
        return Param(str(name), type_, span=_span(meta))

    def fn_def(self, meta, name, *rest):
        *params, return_type, body = rest
        return FnDef(str(name), _present(params), return_type, body, span=_span(meta))

    def algorithm(self, meta, name, *members):
        metadata, inputs, outputs, aliases, functions, body = [], [], [], [], [], []
        for member in members:
            if isinstance(member, Meta):
                metadata.append(member)
            elif isinstance(member, IODecl):
                (inputs if member.direction == "input" else outputs).append(member.param)
            elif isinstance(member, TypeAlias):
                aliases.append(member)
            elif isinstance(member, FnDef):
                functions.append(member)
            else:
                body.append(member)
        return Algorithm(str(name), tuple(metadata), tuple(inputs), tuple(outputs),
                         tuple(aliases), tuple(functions), tuple(body), span=_span(meta))

    def start(self, meta, *items):
        return Module(tuple(items), span=_span(meta))


@lru_cache(maxsize=1)
def _lark() -> Lark:
    grammar = files("cipherlab.frontend").joinpath("grammar.lark").read_text(encoding="utf-8")
    # The grammar is verified conflict-free by tests/unit/test_parser.py, which
    # builds it with strict=True (that needs the `interegular` dev dependency).
    return Lark(grammar, parser="lalr", propagate_positions=True)


_FRIENDLY_TERMINALS = {
    "NAME": "a name", "INT": "a number", "HEX_NUMBER": "a hex number", "BIN_NUMBER": "a binary number",
    "BYTES_LIT": 'a byte string h"..."', "STRING": "a string", "META_KEY": "'kind' or 'parameter_set'",
    "IO_DIR": "'input' or 'output'", "$END": "end of input",
    "CMP_OP": "a comparison", "SHIFT_OP": "a shift", "ADD_OP": "'+' or '-'", "MUL_OP": "'*', '/' or '%'",
    "UN_OP": "'~' or '-'",
}


def _describe_terminal(name: str) -> str:
    if name in _FRIENDLY_TERMINALS:
        return _FRIENDLY_TERMINALS[name]
    try:
        pattern = _lark().get_terminal(name).pattern
    except KeyError:
        return name
    return repr(pattern.value) if pattern.type == "str" else name


def _describe_error(error: UnexpectedInput) -> str:
    where = f"line {error.line}, column {error.column}"
    if isinstance(error, UnexpectedCharacters):
        return f"Unexpected character {error.char!r} at {where}"
    if isinstance(error, UnexpectedToken):
        found = "end of input" if error.token.type == "$END" else repr(str(error.token))
        expected = sorted({_describe_terminal(name) for name in error.expected})
        return f"Unexpected {found} at {where}; expected {', '.join(expected)}"
    if isinstance(error, UnexpectedEOF):
        return "Unexpected end of input"
    return str(error)


def parse(source: str) -> Module:
    """Parse cipherLab source text into a :class:`Module` AST."""
    try:
        tree = _lark().parse(source)
    except UnexpectedInput as error:
        raise ParseError(_describe_error(error)) from None
    try:
        return ToAST().transform(tree)
    except VisitError as error:          # e.g. an invalid escape in a string literal
        raise ParseError(str(error.orig_exc)) from error.orig_exc
