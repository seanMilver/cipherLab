import pytest

from cipherlab.compiler.compiler import compile_source
from cipherlab.runtime import runtime
from cipherlab.runtime.runtime import ExecutionError, execute

@pytest.fixture(autouse=True, params=runtime.ENGINES)
def engine(request, monkeypatch):
    """Every test in this file runs on both engines."""
    monkeypatch.setattr(runtime, "DEFAULT_ENGINE", request.param)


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


def run(body: str, inputs: dict[str, bytes], decls: str, output: str = "[32]", **kw) -> bytes:
    source = f'algorithm T {{\n kind = "k"\n parameter_set = "p"\n {decls}\n output o: {output}\n{body}\n}}'
    return execute(compile_source(source), inputs, **kw)["o"]


def run32(body: str, x: int, y: int = 0) -> int:
    out = run(body, {"x": x.to_bytes(4, "big"), "y": y.to_bytes(4, "big")}, "input x: [32]\n input y: [32]")
    return int.from_bytes(out, "big")


@pytest.mark.parametrize("body, x, y, expected", [
    ("return x ^ y", 0xF0F0F0F0, 0xFFFF0000, 0x0F0FF0F0),
    ("return x & y | 1", 0xF0F0F0F0, 0xFFFF0000, 0xF0F00001),
    ("return ~x", 0, 0, 0xFFFFFFFF),
    ("return x + y", 0xFFFFFFFF, 2, 1),                  # wraps modulo 2^32
    ("return x - y", 0, 1, 0xFFFFFFFF),
    ("return x * y", 0x10000, 0x10000, 0),
    ("return x / y + x % y", 17, 5, 3 + 2),
    ("return -x", 1, 0, 0xFFFFFFFF),
    ("return x << 4", 0x80000001, 0, 0x00000010),
    ("return x >> 4", 0x80000001, 0, 0x08000000),
    ("return x <<< 4", 0x80000001, 0, 0x00000018),
    ("return x >>> 4", 0x80000001, 0, 0x18000000),
    ("return x <<< 36", 0x80000001, 0, 0x00000018),      # rotation amount is taken mod 32
    ("return x[0 .. 16] ++ y[16 .. 32]", 0xAAAABBBB, 0xCCCCDDDD, 0xAAAADDDD),
])
def test_word_operations(body, x, y, expected):
    assert run32(body, x, y) == expected


def test_bit_indexing_is_most_significant_first():
    assert run32("let r: [32] = 0\nr[31] = x[0]\nreturn r", 0x80000000) == 1


def test_loops_conditions_and_comparisons():
    body = """
      let acc: [32] = 0
      for i in 0 .. 10 {
        if acc < 100 { acc = acc + x } else { acc = acc ^ 0xffffffff }
      }
      return acc
    """
    acc = 0
    for _ in range(10):
        acc = acc + 30 if acc < 100 else acc ^ 0xFFFFFFFF
    assert run32(body, 30) == acc


def test_functions_split_and_join():
    body = """
      fn bswap(w: [32]) -> [32] {
        let b: [4][8] = split(w)
        return join([b[3], b[2], b[1], b[0]])
      }
      return bswap(x)
    """
    assert run32(body, 0x11223344) == 0x44332211


def test_byte_sequences_are_element_wise():
    out = run("return k ^ m", {"k": bytes([1, 2, 3]), "m": bytes([3, 3, 3])},
              "input k: [3][8]\n input m: [3][8]", output="[3][8]")
    assert out == bytes([2, 1, 0])


def test_bytes_literal_concat_and_primitives():
    out = run('let d: [32][8] = sha3_256(m ++ h"00")\nreturn d[0 .. 4]', {"m": b"abc"},
              "input m: Bytes", output="[4][8]")
    import hashlib
    assert out == hashlib.sha3_256(b"abc\x00").digest()[:4]


def test_execute_hashes_input():
    algorithm = compile_source(SHA3)
    assert execute(algorithm, {"message": b"abc"})["digest"].hex() == (
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
    )


def test_execute_rejects_missing_and_extra_inputs():
    algorithm = compile_source(SHA3)
    with pytest.raises(ExecutionError, match="missing inputs: message"):
        execute(algorithm, {})
    with pytest.raises(ExecutionError, match="unexpected inputs: other"):
        execute(algorithm, {"message": b"", "other": b""})


def test_execute_checks_input_length():
    with pytest.raises(ExecutionError, match=r"Input 'x' must be 4 bytes for type \[32\], got 3"):
        run32_source = 'algorithm T { kind = "k" parameter_set = "p" input x: [32] output o: [32] return x }'
        execute(compile_source(run32_source), {"x": b"abc"})


def test_bytes_to_fixed_size_checks_length_at_run_time():
    with pytest.raises(ExecutionError, match="Expected 4 bytes"):
        run("let d: [4][8] = m\nreturn d", {"m": b"abc"}, "input m: Bytes", output="[4][8]")


def test_division_by_zero():
    with pytest.raises(ExecutionError, match="Division by zero"):
        run32("return x / y", 1, 0)


def test_custom_primitive_must_be_given_to_execute():
    algorithm = compile_source(SHA3.replace("sha3_256", "nope"), primitives=["nope"])
    with pytest.raises(ExecutionError, match="Primitive 'nope' was not given to execute"):
        execute(algorithm, {"message": b""})


def test_custom_primitive_can_be_registered():
    # `reverse` is now a built-in, so the custom primitive gets another name
    primitives = {"flip": lambda b: b[::-1]}
    algorithm = compile_source(SHA3.replace("sha3_256", "flip"), primitives)
    assert execute(algorithm, {"message": b"abc"}, primitives) == {"digest": b"cba"}


def test_primitive_must_return_bytes():
    algorithm = compile_source(SHA3.replace("sha3_256", "bad"), primitives=["bad"])
    with pytest.raises(ExecutionError, match="expected bytes"):
        execute(algorithm, {"message": b""}, {"bad": lambda b: "text"})
