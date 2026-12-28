"""Personal websites at the target's name."""

import httpx
import pytest

from eidolon.core.egress import EgressPolicy
from eidolon.core.state import ScanState
from eidolon.report import build_report_model
from eidolon.sources import websites
from eidolon.sources._http import client
from eidolon.sources.inputs import NameInput
from eidolon.sources.websites import Websites

OWN = """<html><head><title>Jane Doe&#39;s page</title>
<meta name="description" content="Engineer in Reno"></head><body>
<script>var a = "x@tracker.example"</script>
<a href="mailto:Jane@Work.example">Mail</a> (775) 555-0100</body></html>"""
CASINO = "<title>Best casino</title>" + "win " * 200 + "Jane Doe"


@pytest.fixture
def web(monkeypatch, dns):
    pages = {"janedoe.com": OWN, "jane-doe.com": OWN, "janedoe.net": CASINO}
    moved = {
        "jane-doe.com": "https://www.janedoe.com/",
        "janedoe.org": "http://127.0.0.1:11434/",
        "janedoe.me": "http://x.example.com/",
    }
    dns |= {"127.0.0.1": "127.0.0.1", "x.example.com": "10.0.0.1"}
    asked = []

    def answer(_, request: httpx.Request) -> httpx.Response:
        assert request.url.host == "93.184.216.34"
        name = request.headers["host"]
        assert request.extensions["sni_hostname"] == name
        host = name.removeprefix("www.")
        asked.append(host)
        if host in moved:
            return httpx.Response(302, headers={"location": moved[host]})
        if host not in pages:
            raise httpx.ConnectError("no such host")
        return httpx.Response(200, html=pages[host])

    monkeypatch.setenv("TEST_MODE", "false")
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", answer)
    return asked


def test_only_a_page_that_starts_with_the_name_counts(web):
    out = Websites().run(NameInput(name="Jane Doe"))
    (site,) = out.websites
    assert site.title == "Jane Doe's page"
    assert site.emails == ["jane@work.example"]
    assert site.phones == ["(775) 555-0100"]
    assert "janedoe.github.io" in web


def test_a_page_cannot_send_the_scan_to_the_local_network(web):
    Websites().run(NameInput(name="Jane Doe"))
    assert {"janedoe.org", "janedoe.me"} <= set(web)
    assert not {"127.0.0.1", "x.example.com"} & set(web)


@pytest.mark.parametrize("host", ["a..com", "x" * 64 + ".com"])
def test_a_bad_name_is_no_address(host):
    with client(public_only=True) as http, pytest.raises(httpx.ConnectError):
        http.get(f"https://{host}/")


def test_a_proxy_gets_no_local_address(monkeypatch):
    asked = []

    def answer(_, request):
        asked.append(request.url.host)
        return httpx.Response(200)

    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", answer)
    policy = EgressPolicy(proxy="http://127.0.0.1:9")
    with client(policy, public_only=True) as http:
        http.get("https://janedoe.com")
        for local in ("http://10.0.0.1", "http://[::1]", "http://localhost"):
            with pytest.raises(httpx.ConnectError):
                http.get(local)
    assert asked == ["janedoe.com"]


def test_the_report_shows_the_website_to_check(web):
    tool = Websites()
    findings = tool.to_findings(tool.run(NameInput(name="Jane Doe")))
    state = ScanState(findings=findings)
    groups = {g.title: g.items for g in build_report_model(state).known_groups}
    first = groups["Accounts With This Username"][0]
    assert first.startswith('Website shows the name "Jane Doe\'s page"')
    assert 'the email "jane@work.example"' in first


def test_one_word_is_not_a_full_name(web):
    assert Websites().run(NameInput(name="Jane")).checked == 0


def test_an_image_inside_the_page_is_not_text():
    site = websites._parse("https://janedoe.com", OWN + '<img src="data:/9j')
    assert "data:" not in site.text
