"""A failed Blackbird run is not a clean result."""

import json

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

    def go(*lines, found=None):
        text = f"print({chr(10).join(lines)!r})\n"
        if found:
            text += "import pathlib; f = pathlib.Path('results/a@b.com_1/a.json')\n"
            text += "f.parent.mkdir(parents=True)\n"
            text += f"f.write_text({json.dumps(found)!r})\n"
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


def test_no_result_file_stays_on_the_disk(run, tmp_path):
    run(DONE, found=FOUND)
    assert [p.name for p in tmp_path.rglob("*")] == ["blackbird.py"]
    result = run(DONE, NONE)
    assert (result.status, result.findings) == ("ok", [])
