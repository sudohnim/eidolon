"""One opt-out on an invented site on localhost, from the search to the proof."""

import re
import threading
from datetime import date

import httpx
import pytest

from eidolon.app import runner
from eidolon.core import playbooks, subjects
from eidolon.core.optout import Approval, OptOut
from eidolon.core.pages import SeenPage
from eidolon.core.request import ScanRequest
from eidolon.mcp import server
from eidolon.sources.broker_scan import BrokerScan
from tests import broker_site

PEEK = f"""+++
site = "peek.localhost"
name = "Peek"
level = "auto"
harm = "address"
way = "form"
search = "https://peek.localhost/same/search?{{near}}"
optout = "https://peek.localhost/same/optout"
domains = ["peek.localhost"]
needs = ["page link", "email"]
goal = "The page of the person is gone, and a new search does not find it"
confirmation = "Check your email"
confirm_by = "email link"
mail_from = ["peek.localhost"]
days = 7
checked = {date.today()}
+++

1. Paste the link of the page, and give an email address.
"""


@pytest.fixture
def site(tmp_path, monkeypatch):
    """The browser: it opens the links of the invented site on this computer."""
    web = broker_site.serve()
    web.RequestHandlerClass.sent, web.RequestHandlerClass.gone = [], set()
    threading.Thread(target=web.serve_forever, args=(0.01,), daemon=True).start()
    here = f"http://127.0.0.1:{web.server_port}"
    with httpx.Client(trust_env=False) as client:

        def browse(link, data=None):
            url = link.replace("https://peek.localhost", here)
            answer = client.post(url, data=data) if data else client.get(url)
            return answer.status_code, answer.text

        yield browse
    web.shutdown()
    web.server_close()


@pytest.fixture
def peek(tmp_path, monkeypatch):
    (tmp_path / "sites").mkdir()
    (tmp_path / "sites" / "peek.localhost.md").write_text(PEEK)
    monkeypatch.setattr(playbooks, "SITES", tmp_path / "sites")
    playbooks.playbooks.cache_clear()
    yield
    playbooks.playbooks.cache_clear()


def test_the_loop_removes_each_record_and_proves_it(site, peek, monkeypatch):
    monkeypatch.setattr(BrokerScan, "to_findings", lambda self, out: [])
    request = ScanRequest(name="Jane Quackenbush", city="Albany", state="NY")
    scan_id = runner.run_scan(request).scan_id
    run = server.get_run(scan_id)
    assert (run["step"], run["left"]) == ("search", {"search": 1})
    _, text = site(run["sites"][0]["search"])
    links = [f"https://peek.localhost{x}" for x in re.findall(r'href="([^"]+)', text)]
    assert len(links) == 2
    for link in links:
        page = SeenPage(url=link, name="Jane Quackenbush", addresses=["Albany, NY"])
        server.add_page(scan_id, page)
    server.update_plan(scan_id, mine=links)
    run = server.update_run(scan_id, "peek.localhost", "found")
    assert run["step"] == "approve"
    batch = [
        Approval(page=x["page"], fields=x["needs"], receivers=x["domains"])
        for x in run["sites"]
    ]
    run = server.approve_batch(scan_id, batch)
    while run["step"] in ("send", "confirm"):
        row = run["sites"][0]
        if run["step"] == "send":
            _, text = site(row["form"], {"record": row["page"], "email": "j@b.test"})
            assert playbooks.playbook_of(row["site"]).confirmation in text
        status = "sent" if run["step"] == "send" else "confirmed"
        run = server.update_run(scan_id, row["site"], status, row["page"])
    assert [x["record"] for x in broker_site.Site.sent] == links
    [leak] = [x for x in server.get_plan(scan_id)["leaks"] if "Peek" in x["leak"]]
    assert leak["status"] == "done"
    assert "No results" in site("https://peek.localhost/same/search")[1]
    server.update_run(scan_id, "peek.localhost", "not found")
    [leak] = [x for x in server.get_plan(scan_id)["leaks"] if "Peek" in x["leak"]]
    assert leak["status"] == "closed"
    [person] = subjects.everyone()
    assert all(isinstance(x, OptOut) for x in person.optouts)
    assert {x.status for x in person.optouts} == {"gone", "not found"}


@pytest.mark.parametrize(
    "case, page, status, shows",
    [
        ("same", "optout", 200, 'name="record"'),
        ("layout", "optout", 200, "<li>Link of your page"),
        ("harmless", "optout", 200, 'name="state"'),
        ("sensitive", "optout", 200, "driver's license"),
        ("domain", "optout", 200, 'action="https://opt-out.example.net/'),
        ("moved", "optout", 404, "Not found"),
        ("moved", "privacy", 200, 'href="/moved/leave"'),
        ("moved", "leave", 200, 'name="record"'),
        ("closed", "optout", 404, "Not found"),
        ("closed", "privacy", 200, "We sell data"),
        ("error", "optout", 500, "Error"),
        ("captcha", "optout", 200, "not a robot"),
    ],
)
def test_the_site_shows_each_change(site, case, page, status, shows):
    code, text = site(f"https://peek.localhost/{case}/{page}")
    assert code == status and shows in text


def test_a_click_without_the_confirmation_is_no_proof(site):
    data = {"record": "/silent/p/1"}
    assert "Check your email" in site("https://peek.localhost/same/optout", data)[1]
    assert "Check your" not in site("https://peek.localhost/silent/optout", data)[1]
