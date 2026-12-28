"""A failed Blackbird run is not a clean result."""

import json
import threading

import pytest

from eidolon.core import cancel
from eidolon.sources import blackbird
from eidolon.sources.base import collect
from eidolon.sources.inputs import EmailInput

DONE = "Check completed in 1.0 seconds (3 sites)"
NONE = "No accounts were found for the given email"
BAD = "  Error in Async HTTP Request [GET] https://x.com"
FOUND = [{"name": "X", "url": "https://x.com/taken/a@b.com", "status": "FOUND"}]


@pytest.fixture
def run(tmp_path, monkeypatch):
    """Blackbird prints the lines, and writes the accounts that it found."""
    monkeypatch.setenv("TEST_MODE", "false")
    monkeypatch.setattr(blackbird, "BLACKBIRD_DIR", tmp_path)

    def go(*lines, found=None, wait=0):
        text = f"import time; time.sleep({wait}); print({chr(10).join(lines)!r})\n"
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
    # its address is the check of the site, not a page, and it has the email
    assert [(f.platform, f.url) for f in result.findings] == [("X", "")]
    assert "1 of 3 sites" in result.detail


def test_a_cancelled_scan_stops_the_program(run):
    flag = threading.Event()
    token = cancel.FLAG.set(flag)
    threading.Timer(0.5, flag.set).start()
    try:
        assert "cancelled" in run(DONE, NONE, wait=5).detail
    finally:
        cancel.FLAG.reset(token)


def test_the_program_gets_the_proxy_as_an_option(run, monkeypatch):
    # it does not read the variables of its environment
    monkeypatch.setenv("EIDOLON_PROXY", "http://proxy.test:1")
    asked = []
    monkeypatch.setattr(blackbird, "run_program", lambda c, **_: asked.append(c))
    run(DONE, NONE)
    assert asked[0][-2:] == ["--proxy", "http://proxy.test:1"]


def test_no_result_file_stays_on_the_disk(run, tmp_path):
    run(DONE, found=FOUND)
    assert [p.name for p in tmp_path.rglob("*")] == ["blackbird.py"]
    result = run(DONE, NONE)
    assert (result.status, result.findings) == ("ok", [])
