"""Personal websites at the target's name."""

import httpx
import pytest

from eidolon.core.state import ScanState
from eidolon.report import build_report_model
from eidolon.sources import websites
from eidolon.sources.websites import Websites, WebsitesInput

OWN = """<html><head><title>Jane Doe&#39;s page</title>
<meta name="description" content="Engineer in Reno"></head><body>
<script>var a = "x@tracker.example"</script>
<a href="mailto:Jane@Work.example">Mail</a> (775) 555-0100</body></html>"""
CASINO = "<title>Best casino</title>" + "win " * 200 + "Jane Doe"


@pytest.fixture
def web(monkeypatch):
    pages = {"janedoe.com": OWN, "jane-doe.com": OWN, "janedoe.net": CASINO}
    moved = {
        "jane-doe.com": "https://www.janedoe.com/",
        "janedoe.org": "http://127.0.0.1:11434/",
    }
    asked = []

    def answer(request: httpx.Request) -> httpx.Response:
        host = request.url.host.removeprefix("www.")
        asked.append(host)
        if host in moved:
            return httpx.Response(302, headers={"location": moved[host]})
        if host not in pages:
            raise httpx.ConnectError("no such host")
        return httpx.Response(200, html=pages[host])

    monkeypatch.setenv("TEST_MODE", "false")
    monkeypatch.setattr(
        websites,
        "client",
        lambda **kw: httpx.Client(transport=httpx.MockTransport(answer), **kw),
    )
    return asked


def test_only_a_page_that_starts_with_the_name_counts(web):
    out = Websites().run(WebsitesInput(name="Jane Doe"))
    (site,) = out.websites
    assert site.title == "Jane Doe's page"
    assert site.emails == ["jane@work.example"]
    assert site.phones == ["(775) 555-0100"]
    assert "janedoe.github.io" in web


def test_a_page_cannot_send_the_scan_to_the_local_network(web):
    Websites().run(WebsitesInput(name="Jane Doe"))
    assert "janedoe.org" in web and "127.0.0.1" not in web


def test_the_report_shows_the_website_to_check(web):
    tool = Websites()
    findings = tool.to_findings(tool.run(WebsitesInput(name="Jane Doe")))
    state = ScanState(raw_input="x", findings=findings)
    groups = {g.title: g.items for g in build_report_model(state).known_groups}
    first = groups["Accounts That May Be Yours"][0]
    assert first.startswith("Website shows the name Jane Doe's page")
    assert "the email jane@work.example" in first


def test_one_word_is_not_a_full_name(web):
    assert Websites().run(WebsitesInput(name="Jane")).checked == 0


@pytest.mark.parametrize(
    "city, state, elsewhere",
    [("Reno", "NV", ""), ("", "", ""), ("Dover", "DE", "Nevada")],
)
def test_a_page_from_another_state_is_probably_a_namesake(web, city, state, elsewhere):
    web_page = OWN.replace("(775)", "Reno, Nevada (775)")
    site = websites._parse("https://janedoe.com", web_page + '<img src="data:/9j')
    assert "data:" not in site.text
    inp = WebsitesInput(name="Jane Doe", city=city, state=state)
    assert websites._elsewhere(inp, site.text) == elsewhere
    site.elsewhere = elsewhere
    out = websites.WebsitesOutput(websites=[site])
    (found,) = Websites().to_findings(out)
    assert found.payload.get("other_person", "") == elsewhere
    assert (found.confidence == "unverified") == bool(elsewhere)
