"""ChaCha20 known-answer tests from RFC 8439, run through the DSL."""

from pathlib import Path

from cipherlab.compiler.compiler import compile_source
from cipherlab.runtime.runtime import execute

EXAMPLE = Path(__file__).parents[2] / "examples" / "chacha20" / "chacha20_block.cdsl"

QUARTER_ROUND = """
algorithm QuarterRound {
  kind = "permutation"
  parameter_set = "ChaCha20 quarter round"
  type Word = [32]
  input state: [4]Word
  output result: [4]Word

  fn quarter_round(a: Word, b: Word, c: Word, d: Word) -> [4]Word {
    a = a + b
    d = (d ^ a) <<< 16
    c = c + d
    b = (b ^ c) <<< 12
    a = a + b
    d = (d ^ a) <<< 8
    c = c + d
    b = (b ^ c) <<< 7
    return [a, b, c, d]
  }
  return quarter_round(state[0], state[1], state[2], state[3])
}
"""


def test_quarter_round_rfc8439_2_1_1():
    algorithm = compile_source(QUARTER_ROUND)
    state = bytes.fromhex("11111111" "01020304" "9b8d6f43" "01234567")
    assert execute(algorithm, {"state": state})["result"].hex() == "ea2a92f4" "cb1cf8ce" "4581472e" "5881c4bb"


def test_block_function_rfc8439_2_3_2():
    algorithm = compile_source(EXAMPLE.read_text(encoding="utf-8"))
    output = execute(algorithm, {
        "key": bytes(range(32)),
        "counter": (1).to_bytes(4, "little"),
        "nonce": bytes.fromhex("000000090000004a00000000"),
    })
    assert output["keystream"].hex() == (
        "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
        "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"
    )
