"""Keys, leaked values and personal data do not leave through a side door."""

import httpx

from eidolon import config
from eidolon.core import repository
from eidolon.core.request import ScanRequest
from eidolon.mcp import server
from eidolon.sources.base import collect
from eidolon.sources.inputs import EmailInput
from eidolon.sources.whoxy import Whoxy
from tests.invented import load_fixture, run_scan, scan_person


def test_a_failed_request_does_not_show_the_key_or_the_target(real, monkeypatch):
    def fail(self, request):
        return httpx.Response(500, request=request)

    monkeypatch.setenv("WHOXY_API_KEY", "sekret-key")
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", fail)
    sr = collect(Whoxy(), EmailInput(email="jane@b.com"))
    assert sr.status == "error" and "500" in sr.detail
    assert "sekret-key" not in sr.detail and "jane" not in sr.detail


def test_the_log_counts_the_results_and_names_none(caplog):
    caplog.set_level("INFO")
    who = {"email": "test@example.com", "phone": "+12025550143", "name": "Test User"}
    state = scan_person(ScanRequest(**who, state="NV"))
    log = "\n".join(r.getMessage() for r in caplog.records)
    assert "github: an account, 1 emails in its commits" in log
    facts = {"username", "email", "name", "phone", "address", "domain", "company_name"}
    facts |= {"fullname", "location", "computer_name", "malware_family"}
    found = [f.payload | f.model_dump(mode="json") for f in state.findings]
    values = {x[fact] for x in found for fact in facts & x.keys() if x[fact]}
    assert len(values) > 15
    assert [x for x in values if x in log] == []


def test_scrub_removes_a_key_outside_a_url(monkeypatch):
    monkeypatch.setenv("WHOXY_API_KEY", "sekret-key")
    assert config.scrub("bad key sekret-key") == "bad key ***"


def test_the_file_and_the_report_have_no_leaked_value_and_reveal_shows_them():
    res = run_scan(ScanRequest(email="test@example.com"))
    text = server.get_report(res.person)
    hashes = [e["hashed_password"] for e in load_fixture("dehashed")["entries"]]
    assert any(hashes)
    saved = repository.scans(res.person)[-1].read_text()
    for value in filter(None, [*hashes, "hunter2"]):
        assert value not in text and value not in saved
    shown = server.reveal_credentials(res.person)
    assert "hunter2" in shown and "exactly as they leaked" in shown

    repository._live.clear()
    after = server.reveal_credentials(res.person)
    assert "hunter2" not in after and "never stored on disk" in after
    assert "exactly as they leaked" not in after
    assert "hash: ******** (MD5)" in after
