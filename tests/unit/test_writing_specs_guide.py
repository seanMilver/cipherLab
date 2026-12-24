"""Every example in docs/writing-specs.md compiles, runs and fails as the guide says.

The guide is also shown in the GUI's Help tab, so a change to the language that breaks
an example fails here instead of misleading a new user.
"""

import re
from pathlib import Path

import pytest

from cipherlab.compiler.compiler import compile_source
from cipherlab.runtime.runtime import execute

GUIDE = Path(__file__).resolve().parents[2] / "docs" / "writing-specs.md"
BLOCK = re.compile(r"```(cdsl|cdsl-error)\n(.*?)```", re.S)
TRY = re.compile(r"^# try: (\w+) (.*?) -> (.*)$", re.M)
ERROR = re.compile(r"^# error: (.*)$", re.M)


def _blocks(kind):
    found = [(i, code) for i, (k, code) in enumerate(BLOCK.findall(GUIDE.read_text(encoding="utf-8")))
             if k == kind]
    assert found, f"no {kind} examples found"
    return found


def _pairs(text):
    return {name: bytes.fromhex(value) for name, value in (p.split("=") for p in text.split())}


@pytest.mark.parametrize("index,code", _blocks("cdsl"))
def test_example_compiles_and_gives_the_outputs_shown(index, code):
    module = compile_source(code)
    for algorithm, given, expected in TRY.findall(code):
        outputs = execute(module, _pairs(given), algorithm=algorithm)
        assert {name: bytes(value) for name, value in outputs.items()} == _pairs(expected)


@pytest.mark.parametrize("index,code", _blocks("cdsl-error"))
def test_error_example_fails_with_the_message_shown(index, code):
    (message,) = ERROR.findall(code)
    with pytest.raises(Exception, match=re.escape(message)):
        compile_source(code)


def test_the_guide_runs_examples():
    assert len(TRY.findall(GUIDE.read_text(encoding="utf-8"))) >= 8
