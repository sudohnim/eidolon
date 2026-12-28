"""New York's company register: whose company a record is."""

import httpx
import pytest

from eidolon.core.findings import Confidence, CorporateRecord
from eidolon.core.names import same_person
from eidolon.sources import ny_corporations
from eidolon.sources.base import collect
from eidolon.sources.inputs import NameInput
from eidolon.sources.ny_corporations import NyCorporations, NyCorporationsInput
from eidolon.sources.public_records import PublicRecords

ROWS = [
    {"current_entity_name": "FAR INC.", "county": "Erie", "chairman_name": "JOHN DOE"},
    {
        "dos_id": "1",
        "current_entity_name": "NEAR LLC",
        "county": "Kings",
        "dos_process_name": "JOHN P. DOE",
        "dos_process_address_1": "1 MAIN ST",
        "dos_process_city": "BROOKLYN",
        "chairman_name": "ANN ROE",
    },
    {"current_entity_name": "OTHER INC.", "dos_process_name": "JOHNSON DOERR"},
]


@pytest.fixture
def ask(monkeypatch):
    monkeypatch.setenv("TEST_MODE", "false")
    asked = []

    def handler(request):
        asked.append(request.url.params["$where"])
        return httpx.Response(200, json=ROWS)

    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(
        ny_corporations, "client", lambda: httpx.Client(transport=transport)
    )
    return lambda **kw: (NyCorporations().run(NyCorporationsInput(**kw)), asked)


def test_it_keeps_the_person_and_puts_the_same_area_first(ask):
    out, (where,) = ask(name="John Doe", city="Brooklyn")
    near, far = out.records
    assert (near.company_name, near.role, near.same_area) == (
        "NEAR LLC",
        "legal contact",
        True,
    )
    assert near.address == "1 MAIN ST, BROOKLYN"
    assert (far.company_name, far.same_area) == ("FAR INC.", False)
    assert "upper(chairman_name) like '%JOHN%DOE%'" in where


def test_a_company_search_needs_the_exact_name(ask):
    out, (where,) = ask(name="Near, LLC", company=True)
    assert [r.company_name for r in out.records] == ["NEAR LLC"]
    assert where == "upper(current_entity_name) like '%NEAR%LLC%'"


def test_an_accent_does_not_cut_the_name(ask):
    _, (where,) = ask(name="José Núñez")
    assert "'%JOSE%NUNEZ%'" in where


def test_a_full_answer_is_not_the_whole_register(ask, monkeypatch):
    monkeypatch.setattr(ny_corporations, "MAX_ROWS", len(ROWS))
    inp = NyCorporationsInput(name="John Doe")
    assert "read the first 3 entries" in collect(NyCorporations(), inp).detail


def test_a_quote_in_the_name_does_not_reach_the_query(ask):
    _, (where,) = ask(name="Sinead O'Neil' OR 1=1")
    assert where.count("'") == 6


@pytest.mark.parametrize(
    "listed, expected",
    [("JOHN Q DOE, ESQ", True), ("DOE JOHN", False), ("JOHNSON DOE", False)],
)
def test_same_person(listed, expected):
    assert same_person("John Doe", listed) is expected


def test_only_a_new_york_scan_asks_the_register():
    def companies(state):
        inp = NameInput(name="John Doe", city="Queens", state=state)
        found = collect(PublicRecords(), inp).findings
        return {
            f.company_name: f.confidence
            for f in found
            if isinstance(f, CorporateRecord)
        }

    assert companies("NY")["DOE HOLDINGS LLC"] == Confidence.POSSIBLE
    assert "DOE HOLDINGS LLC" not in companies("CA")
