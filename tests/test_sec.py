"""SEC filings: the companies, the roles, and the persons who are no match."""

import httpx
import pytest

from eidolon.core.state import ScanState
from eidolon.pipeline.orgs import find_leads
from eidolon.report.builders import _coverage_subitems
from eidolon.sources import sec
from eidolon.sources.base import collect
from eidolon.sources.fec import FecInput


def _filing(form, date, *filers):
    names, places, ciks = zip(*filers)
    return {
        "_source": {
            "root_forms": [form],
            "file_date": date,
            "display_names": list(names),
            "biz_locations": list(places),
            "ciks": list(ciks),
        }
    }


ACME = ("Acme, Inc.  (ACM)  (CIK 0001)", "New York, NY", "0001")
FILINGS = [
    _filing("D", "2019-02-01", ACME),
    _filing("4", "2023-05-01", ("DOE JANE A  (CIK 0009)", "", "0009"), ACME),
    # she signed this one for another person
    _filing(
        "4",
        "2020-01-01",
        ("ROE RICHARD  (CIK 0008)", "", "0008"),
        ("Law Client Corp  (CIK 0002)", "New York, NY", "0002"),
    ),
    _filing("D", "2022-01-01", ("Far LLC  (CIK 0003)", "Reno, NV", "0003")),
]


@pytest.fixture
def result(monkeypatch):
    asked = []

    def answer(request):
        asked.append(request.url.params)
        hits = {"total": {"value": 250}, "hits": FILINGS}
        return httpx.Response(200, json={"hits": hits})

    transport = httpx.MockTransport(answer)
    monkeypatch.setenv("TEST_MODE", "false")
    monkeypatch.setattr(sec, "client", lambda: httpx.Client(transport=transport))
    out = collect(sec.Sec(), FecInput(name="Jane B. Doe", city="Queens", state="NY"))
    assert '"jane doe" or "doe jane"' in asked[0]["q"].lower()
    assert asked[0]["forms"] == "D,3,4,5"
    return out


def test_companies_of_an_officer(result):
    acme, far = result.findings
    assert (acme.company_name, acme.jurisdiction) == (
        "Acme, Inc.",
        "SEC filings 2019-2023",
    )
    assert (acme.confidence, far.confidence) == ("possible", "unverified")
    assert "read 4 of 250 filings" in result.detail


def test_the_report_names_the_role_and_the_link(result):
    acme, _ = find_leads(ScanState(raw_input="x", findings=result.findings))
    assert acme.link.startswith(
        "officer, director or promoter (SEC filings 2019-2023), name match only "
        "in the same area, New York, NY, https://www.sec.gov/"
    )


def test_other_sources_do_not_show_these_companies(result):
    assert _coverage_subitems("public_records", result.findings) == []
