"""The domains of an email address or a company."""

import httpx

from eidolon.analysis.facts import _state_top_risks
from eidolon.core.state import ScanState
from eidolon.sources.base import collect
from eidolon.sources.inputs import EmailInput
from eidolon.sources.whoxy import Whoxy, WhoxyDomain, WhoxyOutput


def test_a_domain_without_an_end_date_is_not_expired():
    ends = {"a.com": "2999-01-01", "b.com": "2001-01-01", "c.de": ""}
    domains = [WhoxyDomain(domain_name=n, expiry_date=e) for n, e in ends.items()]
    out = WhoxyOutput(total_results=3, domains=domains)
    assert Whoxy().run_summary(out) == (
        "3 domains registered - 1 active, 1 expired, 1 without an end date"
    )
    found = Whoxy().to_findings(out)
    assert [f.payload["active"] for f in found] == [True, False, None]
    [risk] = _state_top_risks(ScanState(findings=found))
    assert "b.com" in risk and "c.de" not in risk


def record(name, seen, ends, **contact):
    return {
        "domain_name": name,
        "query_time": f"{seen} 08:00:00",
        "expiry_date": ends,
        "registrant_contact": contact,
    }


def test_each_page_is_read_once_and_a_domain_has_its_newest_version(
    vendor, monkeypatch
):
    monkeypatch.setenv("WHOXY_API_KEY", "x")
    hidden = {"company_name": "*****", "city_name": "*****", "state_name": "NY"}
    old, new = record("a.com", "2012-01-01", "2013-01-01"), "2024-01-01"
    pages = {
        None: {"search_result": [old], "search_after": "c1", "total_results": 3},
        "c1": {
            "search_result": [
                record("a.com", new, "2999-01-01", **hidden),
                record("b.com", new, "2025-01-01", city_name="Reno", state_name="NV"),
            ]
        },
    }
    asked = []

    def reply(request):
        asked.append(request.url.params.get("search_after"))
        return httpx.Response(200, json={"status": 1, **pages[asked[-1]]})

    vendor["reply"] = reply
    result = collect(Whoxy(), EmailInput(email="jane@b.test"))
    assert asked == [None, "c1"] and not result.detail
    a, b = (f.payload for f in result.findings)
    assert (a["domain"], a["active"]) == ("a.com", True)
    assert (a["company"], a["address"]) == ("", "NY")
    assert b["address"] == "Reno, NV"
