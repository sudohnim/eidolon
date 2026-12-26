"""Blindspot #5 - plaintext credentials never reach disk/stdout by default.

The redaction fix made masking a type property of ``SecretStr``; this locks it
as an *invariant*: a full scan whose findings include a known plaintext password
(``hunter2`` in the dehashed fixture) must not leak it into any written artifact
or report or the stdout print. The only path that exposes it is the
explicit MCP ``reveal_credentials`` gate (asserted in test_mcp).
"""

import os
from pathlib import Path

import pytest

os.environ["TEST_MODE"] = "true"
os.environ.setdefault("HIBP_API_KEY", "test")

from eidolon.core import repository, runner  # noqa: E402
from eidolon.core.request import ScanRequest  # noqa: E402
from eidolon.report import render  # noqa: E402

SECRET = "hunter2"  # the plaintext password in tests/fixtures/dehashed_response.json


@pytest.fixture()
def scanned(tmp_path, monkeypatch):
    monkeypatch.setenv("RESULTS_OUTPUT_PATH", str(tmp_path))
    res = runner.run_scan(ScanRequest(email="test@example.com"))
    return res, tmp_path


def test_no_plaintext_secret_in_json_or_md(scanned, capsys):
    res, out = scanned
    assert SECRET not in capsys.readouterr().out
    report = render(repository.load(res.scan_id))
    assert SECRET not in Path(res.path).read_text() and SECRET not in report
    # the masked marker is what shows instead
    assert "********" in report
