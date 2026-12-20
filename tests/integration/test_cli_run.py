import json
from pathlib import Path

import pytest

from cipherlab.cli.main import main

EXAMPLE = Path(__file__).parents[2] / "examples" / "hello_crypto" / "sha3_digest.cdsl"


def test_run_example_prints_json(capsys):
    assert main(["run", str(EXAMPLE), "--input-hex", "message=616263"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result == {
        "algorithm": "Sha3Digest",
        "kind": "hash",
        "parameter_set": "SHA3-256",
        "outputs": {"digest": {
            "hex": "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
            "bytes": 32,
        }},
    }


@pytest.mark.parametrize("extra, message", [
    (["--input-hex", "message=zz"], "not valid hexadecimal"),
    (["--input-hex", "message"], "Expected NAME=HEX"),
    ([], "missing inputs: message"),
])
def test_run_reports_input_errors(capsys, extra, message):
    with pytest.raises(SystemExit) as exc:
        main(["run", str(EXAMPLE), *extra])
    assert exc.value.code == 2
    assert message in capsys.readouterr().err


def test_run_missing_file(capsys, tmp_path):
    with pytest.raises(SystemExit) as exc:
        main(["run", str(tmp_path / "nope.cdsl")])
    assert exc.value.code == 2
