"""US election donations: which donors count, and what the report says."""

import httpx
import pytest

from eidolon.analysis.summary import analyze
from eidolon.core.places import in_area
from eidolon.core.state import ScanState
from eidolon.report.builders import build_report_model
from eidolon.sources import fec
from eidolon.sources.base import collect
from eidolon.sources.inputs import NameInput


def row(name, street, city, zip_code, date, job="ENGINEER", employer="ACME"):
    return {
        "contributor_name": name,
        "contributor_street_1": street,
        "contributor_street_2": None,
        "contributor_city": city,
        "contributor_state": "NY",
        "contributor_zip": zip_code,
        "contributor_occupation": job,
        "contributor_employer": employer,
        "contribution_receipt_date": f"{date}T00:00:00",
    }


ROWS = [
    row("DOE, JANE", "12-34 99th St 7", "LONG ISLAND CITY", "111022345", "2026-02-04"),
    row("DOE, JANE", "12-34 99th St 7", "LONG ISLAND CITY", "11102", "2024-02-04"),
    row("DOE, JANE A", "9 ELM ST", "BUFFALO", "14201", "2020-01-01", employer=None),
    row("DOE, MARY JANE", "1 A ST", "QUEENS", "11101", "2020-01-01"),
    row("JANE, DOE", "1 A ST", "QUEENS", "11101", "2020-01-01"),
]


@pytest.fixture
def scan(monkeypatch):
    monkeypatch.setenv("TEST_MODE", "false")

    def run(count=5):
        def answer(request):
            assert request.url.params["contributor_name"] == "doe, jane"
            assert request.url.params["contributor_state"] == "NY"
            body = {"results": ROWS, "pagination": {"count": count}}
            return httpx.Response(200, json=body)

        transport = httpx.MockTransport(answer)
        monkeypatch.setattr(fec, "client", lambda: httpx.Client(transport=transport))
        inp = NameInput(name="Jane B Doe", city="Queens", state="New York")
        return collect(fec.Fec(), inp)

    return run


def test_donations_group_by_address_and_namesakes_stay_unverified(scan):
    near, far = scan().findings
    assert near.address == "12-34 99th St 7, LONG ISLAND CITY, NY 11102"
    assert (near.years, near.jobs) == ("2024-2026", ["Engineer at Acme"])
    assert (near.confidence.value, far.confidence.value) == ("possible", "unverified")
    assert far.jobs == ["Engineer"]


def test_a_cut_list_is_incomplete(scan):
    assert scan(count=250).detail == "INCOMPLETE: read the newest 100 of 250 donations"


def test_the_report_leads_with_the_address(scan):
    state = ScanState(findings=scan().findings)
    analysis = analyze(state)
    assert "12-34 99th St 7" in analysis.top_risks[0]
    model = build_report_model(state.model_copy(update={"analysis_result": analysis}))
    group = model.known_groups[0]
    assert "Engineer at Acme" in group.items[0] and "BUFFALO" not in str(
        model.known_groups
    )


@pytest.mark.parametrize(
    "city, zip_code, near, near_zip, same",
    [
        ("Astoria", "11102", "Queens", "", True),
        ("New York", "10001", "Queens", "", False),
        ("Long Island City", "11102", "New York", "", True),
        ("Queens", "", "New York City", "", True),
        ("Mineola", "11501", "New York", "", False),
        ("Queens", "11377", "Long Island City", "", True),
        ("Queens", "", "Astoria", "", True),
        ("Flushing", "11354", "Long Island City", "", True),
        ("Long Island City", "", "Queens", "", True),
        ("Long Island City", "", "New York", "", True),
        ("Brooklyn", "11201", "Long Island City", "", False),
        ("New York", "10001", "Long Island City", "", False),
        ("Syracuse", "13201", "Long Island City", "", False),
        ("The Bronx", "", "Bronx", "", True),
        ("Reno", "89501", "reno", "", True),
        ("Sparks", "89431-01", "Reno", "89431", True),
        ("Reno", "89501", "", "", False),
    ],
)
def test_area(city, zip_code, near, near_zip, same):
    assert in_area(city, zip_code, near, near_zip) is same


@pytest.mark.parametrize("key", ["", "mine"])
def test_a_used_up_limit_gives_the_real_wait_time(monkeypatch, key):
    monkeypatch.setenv("TEST_MODE", "false")
    monkeypatch.setenv("FEC_API_KEY", key)
    transport = httpx.MockTransport(
        lambda _: httpx.Response(429, headers={"retry-after": "8879"})
    )
    monkeypatch.setattr(fec, "client", lambda: httpx.Client(transport=transport))
    detail = collect(fec.Fec(), NameInput(name="Jane Doe", state="NY")).detail
    assert "no requests left for 148 minutes" in detail
    # the advice does not help a user who has a key
    assert ("signup" in detail) is not bool(key)
