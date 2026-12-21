"""The full ACVP match report for ML-KEM-768, against OpenSSL (fast) and the DSL (slow)."""

import json

import pytest

from cipherlab.algorithms.mlkem import ML_KEM_768
from cipherlab.backends.dsl import ML_KEM_EXAMPLE, ML_KEM_OPERATIONS, DSLBackend
from cipherlab.backends.openssl import OpenSSLMLKEM, find_openssl
from cipherlab.cli.main import main
from cipherlab.conformance import load_mlkem_acvp, run_suite

needs_openssl = pytest.mark.skipif(find_openssl() is None, reason="OpenSSL 3.5+ not available")

# 25 keyGen + 25 encaps + 5 valid decaps match; 5 modified-ciphertext decaps show implicit
# rejection; the 20 key-check cases wait for a key-check operation in the spec.
EXPECTED = {"match": 55, "behaviour passed": 5, "failed": 0, "not tested": 20}


def secrets_of(suite):
    """Hex of every secret value in the vectors (inputs and expected outputs)."""
    found = set()
    for case in suite.cases:
        op = ML_KEM_768.operations.get(case.operation)
        if op is None:
            continue
        for fields, values in ((op.inputs, case.inputs), (op.outputs, case.expected)):
            found |= {values[f.name].hex() for f in fields if f.secret and f.name in values}
    return found


@needs_openssl
def test_openssl_matches_every_vector():
    suite = load_mlkem_acvp()
    report = run_suite(OpenSSLMLKEM("ML-KEM-768"), suite)
    assert report.counts == EXPECTED
    dumped = (json.dumps(report.to_dict()) + report.to_text(all_cases=True)).lower()
    assert not [s for s in secrets_of(suite) if s in dumped]


@needs_openssl
def test_cli_prints_the_report(capsys, tmp_path):
    out = tmp_path / "report.json"
    assert main(["conformance", "--backend", "openssl", "--limit", "1", "--json", str(out)]) == 0
    text = capsys.readouterr().out
    assert "ACVP-Server v1.1.0.44" in text and "RESULT: no failures" in text
    assert json.loads(out.read_text())["counts"]["match"] == 3


@pytest.mark.slow
def test_dsl_matches_every_vector():
    report = run_suite(DSLBackend(ML_KEM_768, ML_KEM_EXAMPLE, ML_KEM_OPERATIONS), load_mlkem_acvp())
    assert report.counts == EXPECTED
