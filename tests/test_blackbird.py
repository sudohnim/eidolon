"""A failed Blackbird run is not a clean result."""

import json
import os

import pytest

from eidolon.sources import blackbird
from eidolon.sources.base import collect
from eidolon.sources.inputs import EmailInput

DONE = "Check completed in 1.0 seconds (3 sites)"
NONE = "No accounts were found for the given email"
BAD = "  Error in Async HTTP Request [GET] https://x.com"
FOUND = [{"name": "X", "url": "https://x.com/a", "status": "FOUND"}]


@pytest.fixture
def run(tmp_path, monkeypatch):
    """Blackbird prints the lines, and writes the accounts that it found."""
    monkeypatch.setenv("TEST_MODE", "false")
    monkeypatch.setattr(blackbird, "BLACKBIRD_DIR", tmp_path)
    file = tmp_path / "results" / "a@b.com_01_01_2026_blackbird" / "a.json"
    file.parent.mkdir(parents=True)

    def go(*lines, found=None, old=None):
        if old:
            file.write_text(json.dumps(old))
            os.utime(file, (0, 0))
        text = f"print({chr(10).join(lines)!r})\n"
        if found:
            text += f"open({str(file)!r}, 'w').write({json.dumps(found)!r})\n"
        (tmp_path / "blackbird.py").write_text(text)
        return collect(blackbird.Blackbird(), EmailInput(email="a@b.com"))

    return go


def test_a_run_without_an_answer_is_an_error(run):
    assert run("it stopped early").status == "error"
    assert run(BAD, BAD, BAD, DONE, NONE).status == "error"
    assert run(DONE).status == "error"


def test_an_answer_of_some_sites_has_a_note(run):
    result = run(BAD, DONE, found=FOUND)
    assert [f.url for f in result.findings] == ["https://x.com/a"]
    assert "1 of 3 sites" in result.detail


def test_the_file_of_an_older_run_does_not_count(run):
    result = run(DONE, NONE, old=FOUND)
    assert (result.status, result.findings) == ("ok", [])
