"""From a person to their companies and websites: which leads, and what runs."""

import pytest

from eidolon.core.findings import (
    Account,
    Confidence,
    CorporateRecord,
    Finding,
)
from eidolon.core.request import ScanRequest
from eidolon.core.state import InputClassification, ScanState, SourceResult
from eidolon.pipeline import orgs
from eidolon.pipeline.intake import intake
from eidolon.report.builders import build_report_model

IP = "93.184.216.34"


def person(*findings, email="jane@gmail.com", org=()):
    kinds = [("email", email), *(("org", o) for o in org)]
    targets = [InputClassification(type=k, value=v) for k, v in kinds]
    return ScanState(classifications=targets, findings=list(findings))


def domain(name, company="", active=True, address="1 Main St"):
    payload = {"domain": name, "active": active, "company": company}
    payload["address"] = address
    key = f"domain:{name}"
    return Finding(kind="registered_domain", dedup_key=key, title=name, payload=payload)


def leads(state):
    return {x.value: x.strong for x in orgs.find_leads(state)}


def test_whois_and_the_user_give_strong_leads():
    state = person(
        domain("jane.com", "Jane LLC"),
        domain("old.com", active=False),
        domain("hidden.com", "Domains By Proxy, LLC"),
        org=("Doe Inc", "doe.org"),
    )
    assert leads(state) == dict.fromkeys(
        ["Doe Inc", "doe.org", "jane.com", "Jane LLC", "hidden.com"], True
    )


def test_a_name_match_an_employer_and_a_profile_link_are_weak():
    links = {"website": "https://www.jane.dev/about", "bio": "https://bank.com"}
    accounts = [
        Account(
            dedup_key=key,
            title=key,
            platform=key,
            url=f"https://{key}.com/jane",
            confidence=confidence,
            payload={"profile": profile},
        )
        for key, confidence, profile in (
            ("gravatar", Confidence.CONFIRMED, links),
            ("guess", Confidence.UNVERIFIED, {"website": "https://stranger.com"}),
        )
    ]
    company = CorporateRecord(
        dedup_key="corp:1", title="DOE LLC", company_name="DOE LLC"
    )
    state = person(*accounts, company, email="jane@bigbank.com")
    assert leads(state) == dict.fromkeys(["bigbank.com", "jane.dev", "DOE LLC"], False)


@pytest.fixture
def world(monkeypatch):
    """Fake sources; ``asked`` records (source, input value)."""
    asked = []

    def collect(tool, inp):
        value = tool._input_value(inp)
        asked.append((tool.name, value))
        findings = {"whoxy": [domain("other.com")]}
        return SourceResult(name=tool.name, findings=findings.get(tool.name, []))

    monkeypatch.setattr(orgs, "collect", collect)
    return asked


def test_a_website_shows_what_its_registration_says(world):
    out = orgs.org_node(
        person(domain("jane.com", "Jane LLC"), email="jane@bigbank.com")
    )
    assert world == [("ny_corporations", "Jane LLC"), ("whoxy", "Jane LLC")]
    site, company, weak = build_report_model(out).known_groups
    assert site.title == "Website: jane.com"
    assert site.items[1:] == ["Its registration shows Jane LLC, 1 Main St"]
    assert company.title == "Company: Jane LLC"
    assert weak.items[0].startswith("bigbank.com: ")
    assert "--org" in weak.items[-1]


def test_a_hidden_registration_shows_nothing(world):
    out = orgs.org_node(person(domain("jane.com", "Domains By Proxy", address="")))
    assert world == [] and not out.org_leads[0].facts


def test_the_search_stops_after_one_step(world):
    out = orgs.org_node(person(org=("Jane LLC",)))
    assert world == [("ny_corporations", "Jane LLC"), ("whoxy", "Jane LLC")]
    assert leads_of(out) == {"Jane LLC": True, "other.com": False}


def leads_of(state):
    return {x.value: x.looked_up for x in state.org_leads}


def test_the_org_input_becomes_a_domain_or_a_company():
    sites = ["https://www.Jane.com/x", "Doe & Sons,\nLLC"]
    state = intake(ScanRequest(name="Jane Doe", state="NY", orgs=sites))
    assert [(c.type, c.value) for c in state.classifications] == [
        ("name", "Jane Doe"),
        ("org", "jane.com"),
        ("org", "Doe & Sons, LLC"),
    ]
