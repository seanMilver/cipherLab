"""SHA3-256 known-answer tests (NIST FIPS 202 example values)."""

from pathlib import Path

import pytest

from cryptodsl.compiler.compiler import compile_source
from cryptodsl.runtime.runtime import execute

EXAMPLE = Path(__file__).parents[2] / "examples" / "hello_crypto" / "sha3_digest.cdsl"


@pytest.mark.parametrize("message, digest", [
    (b"", "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"),
    (b"abc", "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"),
])
def test_sha3_256_known_answers(message, digest):
    algorithm = compile_source(EXAMPLE.read_text(encoding="utf-8"))
    assert execute(algorithm, {"message": message})["digest"].hex() == digest
