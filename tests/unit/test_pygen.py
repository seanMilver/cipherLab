"""The translation to Python must behave exactly like the interpreter.

The language and NIST-vector tests also run on both engines; here are the cases that only a
translator can get wrong: which lists are shared, which masks and checks are left out, and
which error comes first.
"""

import random

import pytest

from cipherlab.compiler.compiler import compile_source
from cipherlab.runtime.compiled import compiled
from cipherlab.runtime.runtime import ENGINES, ExecutionError, execute

HEADER = "type Row = [3][8]\ntype Grid = [2][3][8]\n"


def program(body: str, *, functions: str = "", inputs: str = "input g: Grid\n input r: Row",
            outputs: str = "output o: Grid\n output p: Grid") -> str:
    return f'{HEADER}{functions}\nalgorithm T {{\n kind = "k"\n parameter_set = "p"\n {inputs}\n {outputs}\n{body}\n}}'


def outcome(module, inputs, engine):
    try:
        return execute(module, inputs, engine=engine)
    except ExecutionError as exc:
        return str(exc)


def same_on_both(source: str, inputs: dict[str, bytes]):
    module = compile_source(source)
    slow, fast = (outcome(module, inputs, engine) for engine in ("interpreter", "python"))
    assert fast == slow
    return fast


GRID = {"g": bytes([1, 2, 3, 4, 5, 6]), "r": bytes([7, 8, 9])}


# ------------------------------------------------- copies, not references --

@pytest.mark.parametrize("body, functions, expected", [
    ("let a = g\nlet b = a\na[0][0] = 99\nreturn a, b", "", ([99, 2, 3, 4, 5, 6], [1, 2, 3, 4, 5, 6])),
    ("let a = g\nlet b = a[0]\na[0][0] = 99\nreturn a, [b, b]", "", ([99, 2, 3, 4, 5, 6], [1, 2, 3, 1, 2, 3])),
    ("let a = [r, r]\na[0][0] = 99\nreturn a, [r, r]", "", ([99, 8, 9, 7, 8, 9], [7, 8, 9, 7, 8, 9])),
    ("let a = g\na[1] = a[0]\na[0][0] = 99\nreturn a, g", "", ([99, 2, 3, 1, 2, 3], [1, 2, 3, 4, 5, 6])),
    ("let a: Grid = zero()\na[0][0] = 99\nreturn a, g", "", ([99, 0, 0, 0, 0, 0], [1, 2, 3, 4, 5, 6])),
    # a function changes its own copy of an argument
    ("let a = g\nlet b = change(a)\nreturn a, b", "fn change(x: Grid) -> Grid { x[0][0] = 99\n return x }",
     ([1, 2, 3, 4, 5, 6], [99, 2, 3, 4, 5, 6])),
    # ... and may hand back its argument, or the same list twice
    ("let a = g\nlet b = same(a)\na[0][0] = 99\nreturn a, b", "fn same(x: Grid) -> Grid { return x }",
     ([99, 2, 3, 4, 5, 6], [1, 2, 3, 4, 5, 6])),
    ("let (a, b) = twice(g)\na[0][0] = 99\nreturn a, b", "fn twice(x: Grid) -> (Grid, Grid) { return x, x }",
     ([99, 2, 3, 4, 5, 6], [1, 2, 3, 4, 5, 6])),
    ("let (a, b) = twice(g)\na[0][0] = 99\nreturn a, b",
     "fn twice(x: Grid) -> (Grid, Grid) { x[1][2] = 0\n return x, x }", ([99, 2, 3, 4, 5, 0], [1, 2, 3, 4, 5, 0])),
])
def test_assignment_copies(body, functions, expected):
    out = same_on_both(program(body, functions=functions), GRID)
    assert (list(out["o"]), list(out["p"])) == expected


# ---------------------------------------------- masks and checks left out --

def test_masks_are_left_out_only_when_the_range_allows_it():
    source = compiled(compile_source(program(
        "let s = x[24 +: 8] ++ 0x00\nlet t: [16] = 0x00 ++ x[0 +: 8]\nreturn (t + 5) * 2, s + 1",
        inputs="input x: [32]", outputs="output o: [16]\n output p: [16]"))).source
    returned = next(line for line in source.splitlines() if line.strip().startswith("return (("))
    first, second = returned.split(",")
    assert "&" not in first            # at most 520
    assert "&" not in second           # at most 0xff01
    masked = compiled(compile_source(program("return x + 1, x", inputs="input x: [32]",
                                             outputs="output o: [32]\n output p: [32]"))).source
    assert "(v_x + 1) & 0xffffffff" in masked


@pytest.mark.parametrize("body", [
    "return x + x, x - 1",
    "return x * x * x * x, (x * x * x) / 3",
    "return -x, ~(x + 1)",
    "return (x << 9) >> 9, (x + x) >> 1",
    "return (x <<< 7) + 1, (x + x) >>> 7",
    "return (x + x)[3 +: 16] ++ (x - 1)[0 .. 16], x % 7 / 2",
    "let y = x\nfor i in 0 .. 9 { y = y * 3 + i }\nreturn y, y / 5",
    "let n = 128\nlet y: [32] = 0\nfor i in 0 .. 7 { y = y + 300 / n\n n = n / 2 }\nreturn y, x - y",
    "let n = 1\nfor i in 0 .. 40 { n = n * 2 }\nlet y: [32] = n - 1\nreturn y, x ^ (0 - 1 - n)",
])
@pytest.mark.parametrize("x", [0, 1, 0x7FFFFFFF, 0x80000001, 0xFFFFFFFF])
def test_word_arithmetic_wraps_like_the_interpreter(body, x):
    same_on_both(program(body, inputs="input x: [32]", outputs="output o: [32]\n output p: [32]"),
                 {"x": x.to_bytes(4, "big")})


@pytest.mark.parametrize("x", range(0, 256, 5))
def test_indexes_that_depend_on_data_are_checked(x):
    body = "let i = 100 / (x + 1) - 3 + x / 64\nreturn g[x % 2][i], h\"00\"[0 .. 1] ++ r[x / 80 +: 2]"
    out = same_on_both(program(body, inputs="input x: [8]\n input g: Grid\n input r: Row",
                               outputs="output o: [8]\n output p: Row"), {**GRID, "x": bytes([x])})
    assert isinstance(out, dict) or "out of range" in out or out == "Division by zero"


def test_the_first_mistake_is_the_one_reported():
    # Both the outer index (2) and the bit index (9) are wrong; the outer one is evaluated first.
    body = "let a = g\nlet n = x + 1\na[n][0][n + 7] = 1 == 1\nreturn a, g"
    out = same_on_both(program(body, inputs="input x: [8]\n input g: Grid"), {"g": GRID["g"], "x": b"\x01"})
    assert out == "Index 2 is out of range for a sequence of length 2"
    body = "return tab[x][8 / (x - x) +: 8]"
    out = same_on_both("const tab: [2][16] = [1, 2]\n" + program(body, inputs="input x: [8]", outputs="output o: [8]"),
                       {"x": b"\x05"})
    assert out == "Index 5 is out of range for a sequence of length 2"


# ------------------------------------------------------------------ names --

def test_blocks_can_reuse_a_name_with_another_type():
    body = """
      let a = g
      if x < 5 { let t = r
 a[0] = t } else { let t = 7
 a[0][0] = t }
      for t in 0 .. 2 { a[t][2] = t }
      let lambda = a
      return lambda, g
    """
    for x in (0, 9):
        same_on_both(program(body, inputs="input x: [8]\n input g: Grid\n input r: Row"), {**GRID, "x": bytes([x])})


def test_split_of_a_literal():
    out = same_on_both(program("let b: [4][8] = split(0x01020304)\nreturn b", inputs="input x: [8]",
                               outputs="output o: [4][8]"), {"x": b"\0"})
    assert out == {"o": bytes([1, 2, 3, 4])}


# ---------------------------------------------------------------- running --

def test_a_module_is_translated_once_but_constants_follow_the_primitives():
    source = 'const C = tag(h"01")\n' + program("return C ++ m", inputs="input m: Bytes", outputs="output o: Bytes")
    module = compile_source(source, primitives=["tag"])
    first = compiled(module)
    for mark in (b"A", b"B", b"A"):
        for engine in ENGINES:
            out = execute(module, {"m": b"-"}, {"tag": lambda data, mark=mark: mark + data}, engine=engine)
            assert out == {"o": mark + b"\x01-"}
    assert compiled(module) is first


def test_unknown_engine():
    module = compile_source(program("return g, g"))
    with pytest.raises(ValueError, match="unknown engine 'fast'; choose one of: python, interpreter"):
        execute(module, GRID, engine="fast")


def test_random_expressions_agree():
    """Random word and Integer expressions, on random inputs."""
    rng = random.Random(203)

    def expression(depth: int) -> str:
        if depth == 0 or rng.random() < 0.15:
            return rng.choice(["x", "y", "i", "3", "0x0000ffff"])
        a, b = expression(depth - 1), expression(depth - 1)
        op = rng.choice(["+", "-", "*", "/", "%", "^", "&", "<<<", ">>"])
        return f"((x ^ x) + {a} {op} ({b}))" if op in ("+", "-", "*", "/", "%") else f"((y & x) + {a} {op} (x + {b}))"

    for _ in range(150):
        source = program(f"let i = 0\nlet s: [32] = 0\nfor j in 0 .. 3 {{ i = i * 2 + j\n s = s ^ {expression(4)} }}\nreturn s",
                         inputs="input x: [32]\n input y: [32]", outputs="output o: [32]")
        same_on_both(source, {"x": rng.randbytes(4), "y": rng.choice([rng.randbytes(4), bytes(4)])})
