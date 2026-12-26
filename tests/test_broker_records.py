"""Broker cards keep the person's details, and namesakes stay apart."""

import httpx

from eidolon.analysis.facts import _addresses
from eidolon.core.findings import BrokerExposure
from eidolon.core.state import ScanState
from eidolon.report.builders import _broker_line
from eidolon.sources.base import collect
from eidolon.sources.broker_scan import BrokerScan
from eidolon.sources.inputs import NameInput


def _card(name: str, age: int, address: str) -> str:
    return (
        f'<div class="card-block"><span class="larger">{name}</span> Age {age} '
        f'Reno, NV <a href="/x{age}" title="Property Details for the address '
        f'{address}">x</a><a href="/{name.lower().replace(" ", "-")}_id_G{age}">y</a>'
        "</div></div></div>"
    )


def _scan(monkeypatch, *cards: str) -> ScanState:
    def handle(self, request):
        site = request.url.params["url"]
        page = "".join(cards) if "fastpeoplesearch" in site else ""
        body = {"result": {"status_code": 200, "content": page}}
        return httpx.Response(200, json=body, request=request)

    monkeypatch.setenv("TEST_MODE", "false")
    monkeypatch.setenv("SCRAPFLY_API_KEY", "k")
    monkeypatch.setenv("APIFY_API_TOKEN", "")
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", handle)
    inp = NameInput(name="Jane Doe", city="Las Vegas", state="NV")
    sr = collect(BrokerScan(), inp)
    assert sr.status == "ok", sr.detail
    return ScanState(findings=sr.findings)


JANE = _card("Jane Q Doe", 34, "12 Oak St, Reno, NV")


def test_details_are_kept_and_other_names_are_dropped(monkeypatch):
    state = _scan(monkeypatch, JANE, _card("John Smith", 50, "9 Elm St, Reno, NV"))
    [broker] = state.findings_of(BrokerExposure)
    assert [r.name for r in broker.records] == ["Jane Q Doe"]
    assert (broker.severity, broker.confidence) == ("medium", "possible")
    assert broker.records[0].url.endswith("fastpeoplesearch.com/jane-q-doe_id_G34")
    assert _addresses(state) == ["12 Oak St, Reno, NV"]
    line = _broker_line(broker)
    assert "Jane Q Doe, age 34" in line and "12 Oak St" in line


def test_two_namesakes_give_no_address_fact(monkeypatch):
    state = _scan(monkeypatch, JANE, _card("Jane Doe", 71, "9 Elm St, Reno, NV"))
    [broker] = state.findings_of(BrokerExposure)
    assert len(broker.records) == 2
    assert _addresses(state) == []


def test_a_card_without_its_own_link_gives_the_page_of_the_search(monkeypatch):
    card = JANE.replace("/jane-q-doe_id", "/sam-doe_id")
    [broker] = _scan(monkeypatch, card).findings_of(BrokerExposure)
    url = "https://www.fastpeoplesearch.com/name/jane-doe_las-vegas-nv"
    assert broker.records[0].url == url
