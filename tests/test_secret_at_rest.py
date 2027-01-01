"""Blindspot #5 - plaintext credentials never reach disk/stdout by default.

The redaction fix made masking a type property of ``SecretStr``; this locks it
as an *invariant*: a full scan whose findings include a known plaintext password
(``hunter2`` in the dehashed fixture) must not leak it into any written artifact
or report or the stdout print.
"""

import pytest

from eidolon.core import repository
from eidolon.core.request import ScanRequest
from eidolon.report import render
from tests.invented import scan_person

SECRET = "hunter2"  # the plaintext password in tests/fixtures/dehashed_response.json


@pytest.fixture()
def scanned(tmp_path, monkeypatch):
    monkeypatch.setenv("RESULTS_OUTPUT_PATH", str(tmp_path))
    res = scan_person(ScanRequest(email="test@example.com"))
    return res, tmp_path


def test_no_plaintext_secret_in_json_or_md(scanned, capsys):
    res, out = scanned
    assert SECRET not in capsys.readouterr().out
    report = render(repository.load(res.person))
    assert SECRET not in repository.path_of(res).read_text() + report
    assert "(7 characters, the first is h)" in report
