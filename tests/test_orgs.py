"""From a person to their companies and websites: which leads, and what runs."""

import socket

import pytest

from eidolon.core.findings import (
    Account,
    Confidence,
    CorporateRecord,
    ExposedHost,
    Finding,
    Vulnerability,
)
from eidolon.core.runner import build_raw_input
from eidolon.core.state import InputClassification, ScanState, SourceResult
from eidolon.pipeline import cves, orgs
from eidolon.pipeline.classify import intake_node
from eidolon.report.builders import build_report_model

IP = "93.184.216.34"


def person(*findings, email="jane@gmail.com", org=()):
    kinds = [("email", email), *(("org", o) for o in org)]
    targets = [InputClassification(type=k, value=v, raw=v) for k, v in kinds]
    return ScanState(raw_input="x", classifications=targets, findings=list(findings))


def domain(name, company="", active=True):
    payload = {"domain": name, "active": active, "company": company}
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
        findings = {
            "crtsh": [
                Finding(dedup_key=n, title=n) for n in ("*.jane.com", "shop.jane.com")
            ],
            "shodan": [
                ExposedHost(
                    dedup_key=f"host:{value}",
                    title=f"Exposed host {value}",
                    ip=value,
                    ports=[443],
                    cpes=["cpe:/a:f5:nginx:1.25.3"],
                )
            ],
            "nvd": [
                Vulnerability(
                    dedup_key="v", cve_id="CVE-1", product="f5 nginx 1.25.3", cvss=9.8
                )
            ],
            "whoxy": [domain("other.com")],
        }
        return SourceResult(name=tool.name, findings=findings.get(tool.name, []))

    dns = {"jane.com": IP, "shop.jane.com": IP, "www.jane.com": "10.0.0.5"}

    def lookup(name):
        if name not in dns:
            raise socket.gaierror
        return dns[name]

    monkeypatch.setenv("TEST_MODE", "false")
    monkeypatch.setattr(orgs.socket, "gethostbyname", lookup)
    monkeypatch.setattr(orgs, "collect", collect)
    monkeypatch.setattr(cves, "collect", collect)
    return asked


def test_a_strong_website_is_looked_up_and_reported(world):
    out = orgs.org_node(person(domain("jane.com"), email="jane@bigbank.com"))
    assert world == [
        ("crtsh", "jane.com"),
        ("shodan", IP),
        ("nvd", "f5 nginx 1.25.3"),
    ]
    (host,) = out.findings_of(ExposedHost)
    assert host.title == f"Exposed host {IP} (jane.com, shop.jane.com)"
    site, weak = build_report_model(out).known_groups
    assert site.title == "Website: jane.com"
    assert site.items[1:] == [
        "Names in certificates: shop.jane.com",
        f"Host {IP}: open ports 443; 1 possible CVEs, worst CVE-1 (9.8)",
    ]
    assert weak.items[0].startswith("bigbank.com: ")
    assert "--org" in weak.items[-1]


def test_the_search_stops_after_one_step(world):
    out = orgs.org_node(person(org=("Jane LLC",)))
    assert world == [("ny_corporations", "Jane LLC"), ("whoxy", "Jane LLC")]
    assert leads_of(out) == {"Jane LLC": True, "other.com": False}


def leads_of(state):
    return {x.value: x.looked_up for x in state.org_leads}


def test_a_proxied_scan_does_not_resolve_names(world, monkeypatch):
    monkeypatch.setenv("EIDOLON_PROXY", "http://127.0.0.1:9")
    out = orgs.org_node(person(domain("jane.com")))
    assert world == [("crtsh", "jane.com")]
    assert out.results["DNS"].status == "skipped"


def test_the_org_input_becomes_a_domain_or_a_company():
    raw = build_raw_input(
        name="Jane Doe", orgs=["https://www.Jane.com/x", "Doe & Sons,\nLLC"]
    )
    state = intake_node(ScanState(raw_input=raw))
    assert [(c.type, c.value) for c in state.classifications] == [
        ("name", "Jane Doe"),
        ("org", "jane.com"),
        ("org", "Doe & Sons, LLC"),
    ]
