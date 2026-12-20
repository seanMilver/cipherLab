import pytest

from cipherlab.compiler.compiler import CompileError, compile_source
from cipherlab.compiler.types import BIT, BYTES, INTEGER, SeqT, word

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


def program(body: str, inputs: str = "input x: [32]\n input y: [32]", output: str = "[32]") -> str:
    return f'algorithm T {{\n kind = "k"\n parameter_set = "p"\n {inputs}\n output o: {output}\n{body}\n}}'


def test_sha3_example_checks():
    algorithm = compile_source(SHA3).algorithm()
    assert algorithm.name == "Sha3Digest"
    assert algorithm.input_types == {"message": BYTES}
    assert algorithm.outputs == (("digest", BYTES),)


def test_types_are_recorded_per_node():
    checked = compile_source(program("let z = x ^ y\nlet n = 3\nlet b = x == y\nreturn z + 1"))
    let_z, let_n, let_b, ret = checked.algorithm().ast.body
    assert checked.types[let_z] == word(32)
    assert checked.types[let_n] == INTEGER
    assert checked.types[let_b] == BIT
    assert checked.types[ret.values[0].right] == word(32)      # the literal 1 takes x's width


def test_literal_takes_width_from_either_side():
    checked = compile_source(program("return 1 + x"))
    assert checked.types[checked.algorithm().ast.body[0].values[0].left] == word(32)


def test_aliases_sequences_and_builtins():
    checked = compile_source(program(
        """
        type Word = [32]
        let bytes: [8][8] = split(x ++ y)
        let words: [2]Word = split(join(bytes))
        let top: [4] = x[0 .. 4]
        return words[1]
        """))
    lets = checked.algorithm().ast.body
    assert checked.types[lets[0]] == SeqT(8, word(8))
    assert checked.types[lets[1]] == SeqT(2, word(32))
    assert checked.types[lets[2]] == word(4)


def test_bytes_convert_to_fixed_size_bytes():
    compile_source(program("let d: [32][8] = sha3_256(m)\nreturn d", inputs="input m: Bytes", output="Bytes"))


@pytest.mark.parametrize("body, message", [
    # the example from the design: valid syntax, wrong types
    ("let s: [16] = 0\nreturn x ^ s", r"Operands of '\^' must have the same type, got \[32\] and \[16\]"),
    ("return x + missing", "Unknown value 'missing'"),
    ("let x = 1\nreturn x", "Duplicate declaration for 'x'"),
    ("let z = 1\nx = y\nreturn x", "Cannot assign to input 'x'"),
    ("for i in 0 .. 4 { i = 1 }\nreturn x", "Cannot assign to loop variable 'i'"),
    ("for i in 0 .. 4 { let t = x }\nreturn t", "Unknown value 't'"),        # block scoping
    ("let b: [8] = 256\nreturn x", r"Literal 256 does not fit in \[8\]"),
    ("let z = 1 ^ 2\nreturn x", "add a type annotation"),    # no context gives the literals a width
    ('return h"00" ++ x', r"'\+\+' needs sequences of the same element type"),
    ("return x[32]", r"Index 32 is out of range for \[32\]"),
    ("return x[3 .. 40]", "out of range"),
    ("return x[0 .. y]", "Slice bounds must be constant"),
    ("for i in 0 .. y { }\nreturn x", "Loop bounds must be constant"),
    ("if x { }\nreturn x", "condition of 'if' must be a Bit"),
    ("let w = split(x)\nreturn x", "split needs a known result type"),
    ("return join(x)", "join expects a sequence of fixed-size sequences"),
    ("return sha3_256(x)", "Argument 1 of primitive 'sha3_256' must be Bytes"),
    ("return o", "output 'o' has no value"),
    ("let let_ok = 1\nreturn x\nreturn y", "only allowed as the last statement"),
    ("let z = x", "must end with a return statement"),
    ("let z: Int = x\nreturn x", "Unknown type 'Int'"),
])
def test_semantic_errors(body, message):
    with pytest.raises(CompileError, match=message):
        compile_source(program(body))


def test_error_messages_include_position():
    with pytest.raises(CompileError, match=r"Unknown value 'missing' at line 7, column 12"):
        compile_source(program("return x + missing"))


@pytest.mark.parametrize("body, message", [
    ("fn f(a: [32]) -> [32] { return a }\nreturn f(x, y)", "expects 1 argument"),
    ("fn f(a: [32]) -> [32] { return a }\nreturn f(m)", r"Parameter 'a' of 'f' expects \[32\], got \[8\]"),
    ("fn f(a: [32]) -> [32] { return g(a) }\nfn g(a: [32]) -> [32] { return a }\nreturn x", "used before it is defined"),
    ("fn f(a: [32]) -> [32] { return f(a) }\nreturn x", "used before it is defined"),
    ("fn f(a: [32]) -> [32] { return x }\nreturn x", "Unknown value 'x'"),       # functions see only parameters
    ("fn join(a: [32]) -> [32] { return a }\nreturn x", "already defined"),
    ("fn f(a: [32]) -> [16] { return a }\nreturn x", r"return value expects \[16\], got \[32\]"),
])
def test_function_errors(body, message):
    with pytest.raises(CompileError, match=message):
        compile_source(program(body, inputs="input x: [32]\n input m: [8]"))


@pytest.mark.parametrize("old, new, message", [
    ('kind = "hash"', "", "'kind' and 'parameter_set'"),
    ('kind = "hash"', 'kind = "hash"\n kind = "mac"', "'kind' may be declared only once"),
    ("input message: Bytes", "input message: [3]", "whole number of bytes"),
    ("output digest: Bytes", "output digest: Bytes\n output other: Bytes",
     r"The return value expects \(Bytes, Bytes\), got \[32\]\[8\]"),     # two outputs need two values
    ("let digest_value", "let message", "Duplicate declaration for 'message'"),
    ("let digest_value", "let digest", "Duplicate declaration for 'digest'"),
])
def test_algorithm_level_errors(old, new, message):
    with pytest.raises(CompileError, match=message):
        compile_source(SHA3.replace(old, new))
