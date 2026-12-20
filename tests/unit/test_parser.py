import pytest

from cryptodsl.frontend.ast import (
    Assign, BinOp, BinOpKind, BytesLit, Call, For, If, Index, IntLit, Let, NamedType, Return, SeqLit,
    SeqType, Slice, UnOp, UnOpKind, Var,
)
from cryptodsl.frontend.parser import ParseError, parse


def parse_alg(source: str):
    """Parse a file and return its only algorithm."""
    return parse(source).algorithms[0]

SHA3 = """
algorithm Sha3Digest {
  kind = "hash"
  parameter_set = "SHA3-256"
  input message: Bytes
  output digest: Bytes
  let digest_value = sha3_256(message)
  return digest_value
}
"""


def wrap(body: str) -> str:
    return f'algorithm T {{\n kind = "k"\n parameter_set = "p"\n output o: Bytes\n{body}\n}}'


def expr_of(text: str):
    """Parse ``text`` as the value of a let statement."""
    let = parse_alg(wrap(f"let x = {text}")).body[0]
    assert isinstance(let, Let)
    return let.value


def test_parse_sha3_example():
    algorithm = parse_alg(SHA3)
    assert algorithm.name == "Sha3Digest"
    assert algorithm.kind == "hash"
    assert algorithm.parameter_set == "SHA3-256"
    assert [(p.name, p.type.name) for p in algorithm.inputs] == [("message", "Bytes")]
    assert [(p.name, p.type.name) for p in algorithm.outputs] == [("digest", "Bytes")]
    let, ret = algorithm.body
    assert isinstance(let, Let) and let.name == "digest_value" and let.declared_type is None
    assert isinstance(let.value, Call) and let.value.func == "sha3_256"
    assert isinstance(let.value.args[0], Var) and let.value.args[0].name == "message"
    assert isinstance(ret, Return) and isinstance(ret.values[0], Var) and ret.values[0].name == "digest_value"


def test_zero_argument_call_is_not_a_variable():
    call = expr_of("nonce()")
    assert isinstance(call, Call) and call.func == "nonce" and call.args == ()
    assert isinstance(expr_of("nonce"), Var)


def test_nodes_carry_source_positions():
    let = parse_alg(SHA3).body[0]
    assert (let.span.line, let.span.column) == (7, 3)
    assert (let.value.span.line, let.value.span.column) == (7, 22)


@pytest.mark.parametrize("text, width, value", [
    ("0xff", 8, 255), ("0x0001", 16, 1), ("0b101", 3, 5), ("42", None, 42),
])
def test_number_literals(text, width, value):
    literal = expr_of(text)
    assert isinstance(literal, IntLit) and (literal.width, literal.value) == (width, value)


def test_bytes_literal():
    literal = expr_of('h"deadBEEF"')
    assert isinstance(literal, BytesLit) and literal.value == bytes.fromhex("deadbeef")


def test_precedence_and_associativity():
    # a ^ b & c + d <<< 1  ==  a ^ (b & ((c + d) <<< 1))
    e = expr_of("a ^ b & c + d <<< 1")
    assert e.op is BinOpKind.XOR
    assert e.right.op is BinOpKind.AND
    assert e.right.right.op is BinOpKind.ROTL
    assert e.right.right.left.op is BinOpKind.ADD
    # left-associative: a - b - c  ==  (a - b) - c
    e = expr_of("a - b - c")
    assert e.op is BinOpKind.SUB and isinstance(e.left, BinOp) and isinstance(e.right, Var)
    # comparisons bind loosest: x & 1 == 0  ==  (x & 1) == 0
    e = expr_of("x & 1 == 0")
    assert e.op is BinOpKind.EQ and e.left.op is BinOpKind.AND
    # parentheses override
    assert expr_of("(a ^ b) & c").op is BinOpKind.AND


def test_unary_and_postfix():
    e = expr_of("~x[0] ++ -y")
    assert e.op is BinOpKind.CONCAT
    assert isinstance(e.left, UnOp) and e.left.op is UnOpKind.NOT and isinstance(e.left.operand, Index)
    assert isinstance(e.right, UnOp) and e.right.op is UnOpKind.NEG
    s = expr_of("k[0 .. 4]")
    assert isinstance(s, Slice) and (s.start.value, s.end.value) == (0, 4)
    seq = expr_of("[1, a, f(b)]")
    assert isinstance(seq, SeqLit) and len(seq.items) == 3


def test_types_and_declarations():
    algorithm = parse_alg(wrap("""
      type Word = [32]
      input key: [16][8]
      fn f(a: Word, n: Integer) -> [4]Word { return [a, a, a, a] }
      let x: Word = 0
      return x
    """))
    alias = algorithm.type_aliases[0]
    assert alias.name == "Word" and isinstance(alias.type, SeqType) and alias.type.elem is None
    key_type = algorithm.inputs[0].type
    assert (key_type.length, key_type.elem.length, key_type.elem.elem) == (16, 8, None)
    fn = algorithm.functions[0]
    assert fn.name == "f" and [p.name for p in fn.params] == ["a", "n"]
    assert isinstance(fn.return_type.elem, NamedType) and fn.return_type.elem.name == "Word"


def test_statements():
    body = parse_alg(wrap("""
      let s: [4][8] = h"00010203"
      for i in 0 .. 4 {
        s[i] = s[i] + 1
        if s[i] == 0 { s[0] = 1 } else { s[1] = 2 }
      }
      return s
    """)).body
    assert [type(stmt) for stmt in body] == [Let, For, Return]
    loop = body[1]
    assert loop.var == "i" and [type(stmt) for stmt in loop.body] == [Assign, If]
    assert isinstance(loop.body[0].target, Index)
    assert len(loop.body[1].else_body) == 1


@pytest.mark.parametrize("source, message", [
    ("algorithm X {", "Unexpected end of input"),
    (SHA3 + "extra", "Unexpected 'extra'"),
    (SHA3.replace("sha3_256(message)", "sha3_256(message;"), "Unexpected character ';'"),
    (SHA3.replace("let digest_value =", "let ="), "Unexpected '=' at line 7, column 7; expected .*a name"),
    (wrap('let x = h"abc"\nreturn x'), "Unexpected"),           # odd number of hex digits
    (wrap('let x = a == b == c\nreturn x'), "Unexpected"),     # comparisons do not chain
])
def test_parse_errors(source, message):
    with pytest.raises(ParseError, match=message):
        parse_alg(source)


def test_parse_error_reports_line_and_column():
    with pytest.raises(ParseError, match="line 7, column 38"):
        parse_alg(SHA3.replace("sha3_256(message)", "sha3_256(message;"))


def test_grammar_has_no_lalr_conflicts():
    from lark import Lark
    from importlib.resources import files
    grammar = files("cryptodsl.frontend").joinpath("grammar.lark").read_text(encoding="utf-8")
    Lark(grammar, parser="lalr", strict=True)       # raises GrammarError on any conflict


def test_sequence_type_is_not_merged_with_next_statement():
    # `[32]` followed by a statement must stay `[32]`, not become the type `[32]acc`.
    algorithm = parse_alg(wrap("input x: [32]\nlet acc = x\nacc = acc + 1\nreturn acc"))
    assert algorithm.inputs[0].type.elem is None
    assert [type(stmt) for stmt in algorithm.body] == [Let, Assign, Return]


def test_statement_after_expression_is_not_indexing():
    body = parse_alg(wrap("let a = b\nlet c = [1, 2]\nreturn a")).body
    assert isinstance(body[0].value, Var) and isinstance(body[1].value, SeqLit)


@pytest.mark.parametrize("body", [
    "let a = 1\ninput x: [32]\nreturn a",        # declarations must come first
    "input x: [32]\nx = 1\nreturn x",             # first statement cannot be an assignment
    "let a = 1\nf(a) = 2\nreturn a",              # only variables can be assigned
    "let a = 1\n(a) = 2\nreturn a",
])
def test_statement_shape_errors(body):
    with pytest.raises(ParseError):
        parse_alg(wrap(body))
