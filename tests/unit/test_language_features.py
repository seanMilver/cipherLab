"""Modules, constants, tuples, hash primitives, `+:` slices and little-endian helpers."""

import hashlib
import random

import pytest

from cipherlab.compiler.checker import FIXED_DIGESTS, XOFS
from cipherlab.compiler.compiler import CompileError, compile_source
from cipherlab.compiler.types import BYTES, SeqT, word
from cipherlab.frontend.ast import ConstDecl, FnDef, LetTuple, SliceFrom, TupleType
from cipherlab.frontend.parser import parse
from cipherlab.runtime import runtime
from cipherlab.runtime.runtime import DEFAULT_PRIMITIVES, ExecutionError, execute

@pytest.fixture(autouse=True, params=runtime.ENGINES)
def engine(request, monkeypatch):
    """Every test in this file runs on both engines."""
    monkeypatch.setattr(runtime, "DEFAULT_ENGINE", request.param)


BYTE = word(8)


def algorithm(body: str, decls: str, name: str = "T") -> str:
    return f'algorithm {name} {{\n kind = "k"\n parameter_set = "p"\n {decls}\n{body}\n}}'


def run(source: str, inputs: dict[str, bytes], **kw) -> dict[str, bytes]:
    return execute(compile_source(source), inputs, **kw)


# ------------------------------------------------------------ primitives --

def test_hash_primitives_match_hashlib():
    source = algorithm(
        "return sha3_512(m), shake128(m, 40), shake256(m ++ h\"00\", 7)",
        "input m: Bytes\n output a: [64][8]\n output b: [40][8]\n output c: [7][8]")
    out = run(source, {"m": b"abc"})
    assert out == {
        "a": hashlib.sha3_512(b"abc").digest(),
        "b": hashlib.shake_128(b"abc").digest(40),
        "c": hashlib.shake_256(b"abc\x00").digest(7),
    }


def test_digest_sizes_are_known_to_the_checker():
    checked = compile_source(algorithm(
        "let a = sha3_256(m)\nlet b = sha3_512(m)\nlet c = shake128(m, 168)\nlet d = shake256(m, n)\nreturn a",
        "input m: Bytes\n input n: [16]\n output o: [32][8]"))
    let_a, let_b, let_c, let_d = checked.algorithm().ast.body[:4]
    assert checked.types[let_a] == SeqT(32, BYTE)
    assert checked.types[let_b] == SeqT(64, BYTE)
    assert checked.types[let_c] == SeqT(168, BYTE)
    assert checked.types[let_d] == BYTES          # length only known at run time


def test_xof_with_run_time_length():
    source = algorithm("return shake256(m, n)", "input m: Bytes\n input n: [16]\n output o: Bytes")
    assert run(source, {"m": b"x", "n": (5).to_bytes(2, "big")})["o"] == hashlib.shake_256(b"x").digest(5)


@pytest.mark.parametrize("body, message", [
    ("return shake128(m)", "shake128 expects 2 argument"),
    ("return shake128(m, 0)", "must be positive"),
    ("return shake128(m, m)", "output length of 'shake128' must be a number"),
    ("let w: [32] = 1\nreturn sha3_512(w)", r"Argument 1 of primitive 'sha3_512' must be Bytes or \[n\]\[8\]"),
])
def test_primitive_errors(body, message):
    with pytest.raises(CompileError, match=message):
        compile_source(algorithm(body, "input m: Bytes\n output o: Bytes"))


def test_overridden_digest_must_have_the_right_size():
    source = algorithm("return sha3_256(m)", "input m: Bytes\n output o: Bytes")
    with pytest.raises(ExecutionError, match="returned 3 bytes, expected 32"):
        run(source, {"m": b""}, primitives={"sha3_256": lambda data: b"abc"})


@pytest.mark.parametrize("call, message", [
    ("sha3_265(m)", "Unknown function 'sha3_265'; did you mean 'sha3_256'\\? at line"),
    ("helpr(m)", "Unknown function 'helpr'; did you mean 'helper'\\?"),
    ("qqq(m)", "Unknown function 'qqq' at line"),
])
def test_undefined_function_is_a_compile_error(call, message):
    # The result is never used, so nothing but this check would catch the mistake.
    source = "fn helper(a: Bytes) -> Bytes { return a }\n" + algorithm(
        f"let unused = {call}\nreturn m", "input m: Bytes\n output o: Bytes")
    with pytest.raises(CompileError, match=message):
        compile_source(source)


def test_checker_knows_every_default_primitive():
    assert set(DEFAULT_PRIMITIVES) == set(FIXED_DIGESTS) | XOFS


# ----------------------------------------------------------------- while --

def test_while_loop():
    source = algorithm(
        """
        let n = x
        let steps: [16] = 0
        while n != 1 {
          if n % 2 == 0 { n = n / 2 } else { n = 3 * n + 1 }
          steps = steps + 1
        }
        return steps
        """,
        "input x: [16]\n output o: [16]")
    assert run(source, {"x": (27).to_bytes(2, "big")})["o"] == (111).to_bytes(2, "big")
    assert run(source, {"x": (1).to_bytes(2, "big")})["o"] == bytes(2)        # condition false at once


@pytest.mark.parametrize("body, message", [
    ("while x { }\nreturn x", r"condition of 'while' must be a Bit \(a comparison\), got \[8\]"),
    ("while x == 0 { return x }\nreturn x", "only allowed as the last statement"),
    ("while x == 0 { let t = x }\nreturn t", "Unknown value 't'"),
    ("let while = x\nreturn x", "reserved word"),
])
def test_while_errors(body, message):
    with pytest.raises(CompileError, match=message):
        compile_source(algorithm(body, "input x: [8]\n output o: [8]"))


# FIPS 203, Algorithm 7, with its unbounded rejection loop. Starting from one
# SHAKE block (112 candidates for 256 coefficients) forces the stream to grow.
SAMPLE_NTT = """
const N = 256
const Q = 3329

algorithm SampleNTT {
  kind = "sampler"
  parameter_set = "ML-KEM"
  input seed: [34][8]
  output coeffs: [N][16]
  let a: [N][16] = zero()
  let count = 0
  let pos = 0
  let size = 168
  let stream: Bytes = shake128(seed, size)
  while count < N {
    if pos == size {
      size = size + 168
      stream = shake128(seed, size)
    }
    let d: [2][12] = split_le(join_le(stream[pos +: 3]))
    pos = pos + 3
    for s in 0 .. 2 {
      if count < N {
        if d[s] < Q {
          a[count] = 0b0000 ++ d[s]
          count = count + 1
        }
      }
    }
  }
  return a
}
"""


def test_sample_ntt_with_while_matches_fips_203():
    module = compile_source(SAMPLE_NTT)
    for i in range(5):
        seed = bytes(range(32)) + bytes([i, 1])
        stream = hashlib.shake_128(seed).digest(3000)
        expected = []
        for b0, b1, b2 in zip(stream[0::3], stream[1::3], stream[2::3]):
            expected += [d for d in (b0 + 256 * (b1 % 16), b1 // 16 + 16 * b2) if d < 3329]
        out = execute(module, {"seed": seed})["coeffs"]
        assert [int.from_bytes(out[j:j + 2], "big") for j in range(0, 512, 2)] == expected[:256]


# ------------------------------------------------- modules and outputs --

KEM_LIKE = """
const N = 4
type Block = [N][8]

# ML-KEM's G: one SHA3-512 call split into two 32-byte halves.
fn g(seed: [32][8]) -> ([32][8], [32][8]) {
  let h = sha3_512(seed)
  return h[0 .. 32], h[32 +: 32]
}

algorithm KeyGen {
  kind = "kem"
  parameter_set = "toy"
  input d: [32][8]
  output ek: [32][8]
  output dk: [32][8]
  let (rho, sigma) = g(d)
  return rho, sigma
}

algorithm Mask {
  kind = "kem"
  parameter_set = "toy"
  input a: Block
  input b: Block
  output c: Block
  return a ^ b
}
"""


def test_module_with_two_algorithms_shares_functions_and_constants():
    module = compile_source(KEM_LIKE)
    assert list(module.algorithms) == ["KeyGen", "Mask"]

    seed = bytes(range(32))
    digest = hashlib.sha3_512(seed).digest()
    assert execute(module, {"d": seed}, algorithm="KeyGen") == {"ek": digest[:32], "dk": digest[32:]}
    assert execute(module, {"a": b"\x0f" * 4, "b": b"\xff" * 4}, algorithm="Mask") == {"c": b"\xf0" * 4}


def test_algorithm_must_be_chosen_when_there_are_several():
    module = compile_source(KEM_LIKE)
    with pytest.raises(CompileError, match="choose one of: KeyGen, Mask"):
        execute(module, {})
    with pytest.raises(CompileError, match="No algorithm named 'Nope'"):
        execute(module, {}, algorithm="Nope")


def test_parser_builds_module_items():
    items = parse(KEM_LIKE).items
    assert [type(item).__name__ for item in items] == ["ConstDecl", "TypeAlias", "FnDef", "Algorithm", "Algorithm"]
    fn = items[2]
    assert isinstance(fn, FnDef) and isinstance(fn.return_type, TupleType)
    assert isinstance(fn.body[-1].values[1], SliceFrom)
    assert isinstance(items[3].body[0], LetTuple) and items[3].body[0].names == ("rho", "sigma")


@pytest.mark.parametrize("source, message", [
    (KEM_LIKE.replace("algorithm Mask", "algorithm KeyGen"), "Algorithm 'KeyGen' is already defined"),
    ("const N = 1", "needs at least one algorithm"),
    (KEM_LIKE.replace("let (rho, sigma) = g(d)", "let (rho, sigma, x) = g(d)"), "Cannot unpack 2 values into 3"),
    (KEM_LIKE.replace("let (rho, sigma) = g(d)", "let both = g(d)"), "unpack them with let"),
    (KEM_LIKE.replace("let (rho, sigma) = g(d)", "let (rho, sigma) = d"), "needs a function call that returns"),
    (KEM_LIKE.replace("return rho, sigma", "return rho"), r"expects \(\[32\]\[8\], \[32\]\[8\]\)"),
    (KEM_LIKE.replace("return h[0 .. 32], h[32 +: 32]", "return h[0 .. 32], h, h"), "Expected 2 return values, got 3"),
    (KEM_LIKE.replace("input a: Block", "input a: ([4][8], [4][8])"), "only allowed as a function's return type"),
])
def test_module_errors(source, message):
    with pytest.raises(CompileError, match=message):
        compile_source(source)


def test_functions_are_visible_only_after_definition_and_algorithm_locals_stay_local():
    late = """
    algorithm A { kind = "k" parameter_set = "p" input x: [8] output o: [8] return f(x) }
    fn f(x: [8]) -> [8] { return x }
    """
    with pytest.raises(CompileError, match="'f' is used before it is defined"):
        compile_source(late)
    local = """
    algorithm A { kind = "k" parameter_set = "p" input x: [8] output o: [8]
      fn f(v: [8]) -> [8] { return v }
      return f(x) }
    algorithm B { kind = "k" parameter_set = "p" input x: [8] output o: [8] return f(x) }
    """
    with pytest.raises(CompileError, match="Unknown function 'f' at line 5"):      # B cannot see A's f
        compile_source(local)


# ------------------------------------------------------------ constants --

def test_constants_in_types_loops_and_arithmetic():
    source = """
    const Q = 3329
    const N = 4
    const HALF: [16] = Q / 2
    type Poly = [N][16]

    fn add_mod(a: [16], b: [16]) -> [16] {
      return (a + b) % Q
    }

    algorithm AddPoly {
      kind = "k"
      parameter_set = "p"
      input f: Poly
      input g: Poly
      output h: Poly
      let out: Poly = f
      for i in 0 .. N {
        out[i] = add_mod(f[i], g[i])
      }
      return out
    }
    """
    f = [3000, 5, 1664, 0]
    g = [1000, 7, 1665, 3328]
    out = run(source, {
        "f": b"".join(x.to_bytes(2, "big") for x in f),
        "g": b"".join(x.to_bytes(2, "big") for x in g),
    })["h"]
    assert [int.from_bytes(out[i:i + 2], "big") for i in range(0, 8, 2)] == [(a + b) % 3329 for a, b in zip(f, g)]


def test_constant_table():
    source = """
    const TABLE: [4][16] = [1, 1729, 2580, 3289]
    algorithm Pick {
      kind = "k"
      parameter_set = "p"
      input i: [8]
      output o: [16]
      return TABLE[i]
    }
    """
    assert run(source, {"i": b"\x01"})["o"] == (1729).to_bytes(2, "big")


@pytest.mark.parametrize("source, message", [
    ("const Q = 3\nalgorithm A { kind = \"k\" parameter_set = \"p\" input x: [8] output o: [8]\n"
     " let y = x\n Q = 4\n return y }", "Cannot assign to constant 'Q'"),
    ("const Q = 3\nalgorithm A { kind = \"k\" parameter_set = \"p\" input x: [8] output o: [8]\n"
     " let Q = x\n return x }", "Duplicate declaration for 'Q'"),
    ("const T: [2][8] = [1, 2]\ntype Bad = [T]\nalgorithm A { kind = \"k\" parameter_set = \"p\" "
     "input x: [8] output o: [8] return x }", "The size 'T' must be an integer constant"),
    ("type Bad = [M]\nconst M = 2\nalgorithm A { kind = \"k\" parameter_set = \"p\" "
     "input x: [8] output o: [8] return x }", "The size 'M' must be an integer constant"),
    ("const B = A\nconst A = 1\nalgorithm A1 { kind = \"k\" parameter_set = \"p\" "
     "input x: [8] output o: [8] return x }", "Unknown value 'A'"),
])
def test_constant_errors(source, message):
    with pytest.raises(CompileError, match=message):
        compile_source(source)


def test_parse_const_with_type():
    const = parse('const Q: [16] = 3329\nalgorithm A { kind = "k" parameter_set = "p" '
                  'input x: [8] output o: [8] return x }').items[0]
    assert isinstance(const, ConstDecl) and const.name == "Q" and const.declared_type.length == 16


# --------------------------------------------------------- `+:` slices --

def test_slice_from_with_variable_start():
    source = algorithm(
        """
        let out: [4][8] = h"00000000"
        for i in 0 .. 4 {
          let chunk = b[i * 2 +: 2]
          out[i] = chunk[0] ^ chunk[1]
        }
        return out
        """,
        "input b: [8][8]\n output o: [4][8]")
    data = bytes([1, 2, 4, 8, 16, 32, 64, 128])
    assert run(source, {"b": data})["o"] == bytes([1 ^ 2, 4 ^ 8, 16 ^ 32, 64 ^ 128])


def test_slice_from_on_words_and_bytes():
    source = algorithm("return x[4 +: 8], m[1 +: 2]", "input x: [16]\n input m: Bytes\n output a: [8]\n output b: [2][8]")
    out = run(source, {"x": bytes([0xAB, 0xCD]), "m": b"wxyz"})
    assert out == {"a": bytes([0xBC]), "b": b"xy"}


def test_slice_from_bounds():
    with pytest.raises(CompileError, match=r"Slice \[3 \+: 2\] is out of range for \[4\]\[8\]"):
        compile_source(algorithm("return b[3 +: 2]", "input b: [4][8]\n output o: [2][8]"))
    with pytest.raises(CompileError, match="must be a positive integer constant"):
        compile_source(algorithm("let n = b[0]\nreturn b[0 +: n]", "input b: [4][8]\n output o: [2][8]"))
    source = algorithm("let i = b[0]\nreturn b[i +: 2]", "input b: [4][8]\n output o: [2][8]")
    with pytest.raises(ExecutionError, match="out of range"):
        run(source, {"b": bytes([3, 0, 0, 0])})


# ------------------------------------------------- little-endian helpers --

def test_join_le_and_split_le_on_words():
    source = algorithm(
        """
        let w = join_le(b)                # bytes as a little-endian word
        let again: [4][8] = split_le(w)
        return w, again, reverse(b)
        """,
        "input b: [4][8]\n output word: [32]\n output back: [4][8]\n output rev: [4][8]")
    out = run(source, {"b": bytes([0x11, 0x22, 0x33, 0x44])})
    assert out == {"word": bytes([0x44, 0x33, 0x22, 0x11]),  # 0x44332211, printed big-endian
                   "back": bytes([0x11, 0x22, 0x33, 0x44]),
                   "rev": bytes([0x44, 0x33, 0x22, 0x11])}


def test_reverse_on_a_word_reverses_bits():
    source = algorithm("return reverse(x)", "input x: [8]\n output o: [8]")
    assert run(source, {"x": bytes([0b1100_0001])})["o"] == bytes([0b1000_0011])


def test_split_le_needs_fixed_size_argument():
    with pytest.raises(CompileError, match="split_le needs a fixed-size argument"):
        compile_source(algorithm("let w: [2][16] = split_le(m)\nreturn m", "input m: Bytes\n output o: Bytes"))


# FIPS 203 ByteEncode_12 / ByteDecode_12, written in the DSL with the new features.
BYTE_CODEC = """
const N = 256
const D = 12

fn byte_encode(f: [N][16]) -> [384][8] {
  let parts: [N][D] = zero()
  for i in 0 .. N {
    parts[i] = f[i][16 - D +: D]          # the low D bits (bit 0 is the most significant)
  }
  return split_le(join_le(parts))         # pack least-significant bit first
}

fn byte_decode(b: [384][8]) -> [N][16] {
  let parts: [N][D] = split_le(join_le(b))
  let f: [N][16] = zero()
  for i in 0 .. N {
    f[i] = 0b0000 ++ parts[i]
  }
  return f
}

algorithm Encode {
  kind = "codec"
  parameter_set = "ByteEncode_12"
  input coeffs: [N][16]
  output bytes: [384][8]
  return byte_encode(coeffs)
}

algorithm Decode {
  kind = "codec"
  parameter_set = "ByteDecode_12"
  input bytes: [384][8]
  output coeffs: [N][16]
  return byte_decode(bytes)
}
"""


def _fips203_byte_encode(f: list[int], d: int) -> bytes:
    """Algorithm 5 of FIPS 203, transcribed literally."""
    bits = [0] * (256 * d)
    for i in range(256):
        a = f[i]
        for j in range(d):
            bits[i * d + j] = a % 2
            a = (a - bits[i * d + j]) // 2
    return bytes(sum(bits[8 * i + j] << j for j in range(8)) for i in range(32 * d))


def test_byte_encode_12_matches_fips_203():
    module = compile_source(BYTE_CODEC)
    rng = random.Random(203)
    coeffs = [rng.randrange(3329) for _ in range(256)]
    encoded = execute(module, {"coeffs": b"".join(c.to_bytes(2, "big") for c in coeffs)},
                      algorithm="Encode")["bytes"]
    assert encoded == _fips203_byte_encode(coeffs, 12)
    decoded = execute(module, {"bytes": encoded}, algorithm="Decode")["coeffs"]
    assert [int.from_bytes(decoded[i:i + 2], "big") for i in range(0, 512, 2)] == coeffs


def test_zero_takes_its_type_from_context():
    source = algorithm("let p: [3][16] = zero()\nreturn p", "input x: [8]\n output o: [3][16]")
    assert run(source, {"x": b"\x00"})["o"] == bytes(6)
    with pytest.raises(CompileError, match=r"zero\(\) needs a known fixed-size type"):
        compile_source(algorithm("let p = zero()\nreturn x", "input x: [8]\n output o: [8]"))


# FIPS 203 SampleNTT reads 3 bytes at a time as two 12-bit candidates d1, d2.
def test_sample_ntt_parsing_matches_fips_203():
    source = algorithm(
        """
        let out: [8][16] = zero()
        for j in 0 .. 4 {
          let pair: [2][12] = split_le(join_le(b[3 * j +: 3]))
          out[2 * j] = 0b0000 ++ pair[0]
          out[2 * j + 1] = 0b0000 ++ pair[1]
        }
        return out
        """,
        "input b: [12][8]\n output o: [8][16]")
    data = bytes(random.Random(7).randrange(256) for _ in range(12))
    expected = []
    for j in range(4):
        b0, b1, b2 = data[3 * j: 3 * j + 3]
        expected += [b0 + 256 * (b1 % 16), b1 // 16 + 16 * b2]        # FIPS 203, Algorithm 7
    out = run(source, {"b": data})["o"]
    assert [int.from_bytes(out[i:i + 2], "big") for i in range(0, 16, 2)] == expected
