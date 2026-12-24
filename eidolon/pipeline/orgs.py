"""From a person to their companies and websites, one step and passive.

A strong lead (WHOIS shows the target's email, or the user confirmed it) gets a
lookup. A weak lead (a name match, a link on a profile) is only listed, because
it can belong to someone else. Nothing here sends traffic to a host: only a scope
file can start an active scan.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import socket
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Literal

from eidolon import config
from eidolon.core.egress import resolve_policy
from eidolon.core.findings import (
    Account,
    CorporateRecord,
    ExposedHost,
    Finding,
    Vulnerability,
    confidence_rank,
    merge_findings,
)
from eidolon.core.state import OrgLead, ScanState, SourceResult
from eidolon.pipeline.cves import look_up_cves, skipped
from eidolon.sources.base import collect
from eidolon.sources.crtsh import Crtsh, CrtshInput
from eidolon.sources.ny_corporations import (
    NyCorporations,
    NyCorporationsInput,
)
from eidolon.sources.shodan import Shodan, ShodanInput
from eidolon.sources.whoxy import Whoxy, WhoxyInput

logger = logging.getLogger(__name__)

Kind = Literal["domain", "company"]

MAX_DOMAINS = 5
MAX_COMPANIES = 3
MAX_NAMES = 20
MAX_HOSTS = 10
MAX_PRODUCTS = 5

DOMAIN_RE = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]+")
_HIDDEN_OWNER = re.compile(
    r"privacy|private|proxy|redacted|whoisguard|withheld|not disclosed|^n/?a$", re.I
)
_MAILBOX_PROVIDERS = set(
    "gmail.com googlemail.com outlook.com hotmail.com live.com msn.com yahoo.com "
    "ymail.com aol.com icloud.com me.com mac.com proton.me protonmail.com pm.me "
    "gmx.com gmx.net mail.com zoho.com fastmail.com hey.com yandex.com tuta.com "
    "tutanota.com qq.com 163.com comcast.net verizon.net att.net".split()
)


def domain_of(url: str) -> str:
    """The domain of a URL or a bare domain, else ""."""
    host = re.sub(r"^https?://", "", url.strip().lower())
    host = re.split(r"[/:?#]", host)[0].removeprefix("www.")
    return host if DOMAIN_RE.fullmatch(host) else ""


def _profile_sites(state: ScanState) -> list[tuple[str, str]]:
    """(website, platform) from the profiles that are probably the target's."""
    accounts = [
        a
        for a in state.findings_of(Account)
        if confidence_rank(a.confidence) >= confidence_rank("probable")
    ]
    platforms = {domain_of(a.url) for a in accounts}
    return [
        (host, a.platform)
        for a in accounts
        for key, value in (a.payload.get("profile") or {}).items()
        if re.search("website|blog|link|url", str(key), re.I)
        for url in re.findall(r"https?://[^\s'\",\]]+", str(value))
        if (host := domain_of(url)) and host not in platforms
    ]


def find_leads(state: ScanState) -> list[OrgLead]:
    """Every company and website that the scan ties to the person."""
    leads: dict[tuple[str, str], OrgLead] = {}

    def add(kind: Kind, value: str, link: str, strong: bool = False) -> None:
        key = (kind, value.lower())
        if value and (key not in leads or (strong and not leads[key].strong)):
            leads[key] = OrgLead(kind=kind, value=value, link=link, strong=strong)

    for c in state.classifications:
        if c.type == "org":
            kind: Kind = "domain" if DOMAIN_RE.fullmatch(c.value) else "company"
            add(kind, c.value, "you confirmed it with --org", strong=True)
    for f in state.generic_findings("registered_domain"):
        if f.payload.get("active"):
            link = "its registration shows your email"
            add("domain", f.title.lower(), link, strong=True)
        company = str(f.payload.get("company") or "")
        if not _HIDDEN_OWNER.search(company):
            add("company", company, f"the registration of {f.title}", strong=True)
    for c in state.classifications:
        domain = c.value.split("@")[-1].lower() if c.type == "email" else ""
        if domain not in _MAILBOX_PROVIDERS:
            add("domain", domain, "the email address uses it, maybe an employer")
    for host, platform in _profile_sites(state):
        add("domain", host, f"a link on the {platform} profile")
    for r in state.findings_of(CorporateRecord):
        area = " in the same area" if r.confidence != "unverified" else ""
        facts = f"{r.role or 'officer'} ({r.jurisdiction}), name match only{area}"
        parts = [facts, r.address, str(r.payload.get("url") or "")]
        add("company", r.company_name, ", ".join(filter(None, parts)))
    return sorted(leads.values(), key=lambda lead: not lead.strong)


def _look_up_company(lead: OrgLead) -> tuple[dict[str, SourceResult], list[OrgLead]]:
    """The register entry of a company, and the domains with its name in WHOIS."""
    results = {}
    inp = NyCorporationsInput(name=lead.value, company=True)
    register = collect(NyCorporations(), inp)
    results[f"New York register: {lead.value}"] = register
    for f in register.findings:
        if isinstance(f, CorporateRecord):
            facts = [f.role, str(f.payload.get("person") or ""), f.address]
            lead.facts.append(f"New York register: {', '.join(filter(None, facts))}")
    whois = collect(Whoxy(), WhoxyInput(company=lead.value))
    results[f"Whoxy: {lead.value}"] = whois
    link = f"WHOIS shows the company name {lead.value}"
    domains: list[Any] = whois.findings
    more = [
        OrgLead(kind="domain", value=f.title.lower(), link=link)
        for f in domains
        if f.payload.get("active")
    ]
    return results, more


def _addresses(names: list[str]) -> dict[str, list[str]]:
    """Public IP -> the names that point to it."""

    def resolve(name: str) -> str:
        try:
            return socket.gethostbyname(name)
        except (OSError, UnicodeError):
            return ""

    out: dict[str, list[str]] = {}
    with ThreadPoolExecutor(10) as pool:
        for name, ip in zip(names, pool.map(resolve, names)):
            if ip and ipaddress.ip_address(ip).is_global:
                out.setdefault(ip, []).append(name)
    return out


def _look_up_domains(
    leads: list[OrgLead],
) -> tuple[dict[str, SourceResult], list[Finding]]:
    """Certificate logs, DNS, Shodan and the CVE lookup for each domain."""
    results: dict[str, SourceResult] = {}
    findings: list[Finding] = []
    with ThreadPoolExecutor(MAX_DOMAINS) as pool:
        logs = pool.map(lambda x: collect(Crtsh(), CrtshInput(domain=x.value)), leads)
        certificates = dict(zip([lead.value for lead in leads], logs))
    names_of: dict[str, list[str]] = {}
    for lead in leads:
        sr = certificates[lead.value]
        results[f"crt.sh {lead.value}"] = sr
        certified: list[Any] = sr.findings
        findings += certified
        seen = [f.title for f in certified if not f.title.startswith("*.")]
        names = list(dict.fromkeys([lead.value, f"www.{lead.value}", *seen]))
        names_of[lead.value] = names[:MAX_NAMES]
        if seen:
            more = f" and {len(seen) - 10} more" if len(seen) > 10 else ""
            lead.facts.append(f"Names in certificates: {', '.join(seen[:10])}{more}")

    # DNS goes around the proxy, so a proxied scan does not resolve names
    if resolve_policy("shodan").proxy:
        detail = "not checked - DNS does not use the proxy, so no host was looked up"
        return results | {"DNS": skipped("DNS", detail)}, findings
    if config.is_test_mode():
        return results, findings

    ips = _addresses(list(dict.fromkeys(n for ns in names_of.values() for n in ns)))
    hosts: list[ExposedHost] = []
    for n, (ip, names) in enumerate(ips.items()):
        label = f"shodan_{ip}"
        if n >= MAX_HOSTS:
            detail = f"not checked - the limit is {MAX_HOSTS} hosts in one scan"
            results[label] = skipped(label, detail)
            continue
        results[label] = collect(Shodan(), ShodanInput(ip=ip))
        for f in results[label].findings:
            if isinstance(f, ExposedHost):
                f.title = f"{f.title} ({', '.join(names)})"
                hosts.append(f)

    cve_results, cves = look_up_cves(hosts, limit=MAX_PRODUCTS)
    for host in hosts:
        found = [v for v in cves if isinstance(v, Vulnerability) and host.ip in v.hosts]
        found.sort(key=lambda v: (not v.exploited, -(v.cvss or 0)))
        ports = ", ".join(str(p) for p in host.ports) or "none"
        owner = f", network of {host.org}" if host.org else ""
        worst = f", worst {found[0].cve_id} ({found[0].cvss})" if found else ""
        fact = (
            f"Host {host.ip}{owner}: open ports {ports}; "
            f"{len(found)} possible CVEs{worst}"
        )
        for lead in leads:
            if set(names_of[lead.value]) & set(ips[host.ip]):
                lead.facts.append(fact)
    return results | cve_results, [*findings, *hosts, *cves]


def org_node(state: ScanState) -> ScanState:
    """Follow the person's strong leads to companies and websites, one step."""
    leads = find_leads(state)
    strong = [lead for lead in leads if lead.strong]
    results = dict(state.results)
    known = {lead.value.lower() for lead in leads}

    companies = [lead for lead in strong if lead.kind == "company"]
    for lead in companies[:MAX_COMPANIES]:
        logger.info("org: company lookup")
        lead.looked_up = True
        found, more = _look_up_company(lead)
        results |= found
        leads += [m for m in more if m.value not in known]
        known |= {m.value for m in more}

    domains = [lead for lead in strong if lead.kind == "domain"][:MAX_DOMAINS]
    findings: list[Finding] = []
    if domains:
        logger.info("org: %d websites", len(domains))
        for lead in domains:
            lead.looked_up = True
        found, findings = _look_up_domains(domains)
        results |= found
    return state.model_copy(
        update={
            "results": results,
            "findings": merge_findings(state.findings, findings),
            "org_leads": leads,
        }
    )
