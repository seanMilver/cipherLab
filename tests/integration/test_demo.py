"""The demo end to end, quick mode with OpenSSL (a few seconds)."""

import pytest

from cipherlab.backends.openssl import find_openssl
from cipherlab.demo import run_demo


@pytest.mark.skipif(find_openssl() is None, reason="OpenSSL 3.5+ not available")
def test_quick_demo_with_openssl(tmp_path):
    lines = []
    ok, out = run_demo("openssl", out=tmp_path, say=lines.append)
    text = "\n".join(lines)
    assert ok
    assert "KeyGen" in text and "Decaps" in text            # step 1 showed Sean's blocks
    assert "RESULT: no failures" in text                     # step 3
    assert "success rate 100%" in text                       # step 4
    assert [line for line in lines if line.startswith("\n" + "=" * 78 + "\n STEP")].__len__() == 5
    summary = (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert "5 match, 1 behaviour passed" in summary and "0 failed" in summary and "everything passed" in summary
    for name in ("1-match-report.json", "2-client-server.json", "3-network.txt"):
        assert (tmp_path / name).exists()
