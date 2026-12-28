"""From a person to their companies and websites, one step and passive.

A strong lead (WHOIS shows the target's email, or the user confirmed it) gets a
lookup. A weak lead (a name match, a link on a profile) is only listed, because
it can belong to someone else. Nothing here sends traffic to a website.
"""

from __future__ import annotations

import logging
import re
from typing import Any, Literal

from eidolon.core.domains import DOMAIN_RE, domain_of
from eidolon.core.findings import (
    Account,
    CorporateRecord,
    confidence_rank,
)
from eidolon.core.state import OrgLead, ScanState, SourceResult
from eidolon.core.streets import town
from eidolon.sources.base import collect
from eidolon.sources.inputs import CompanyInput
from eidolon.sources.ny_corporations import NyCorporations, NyCorporationsInput
from eidolon.sources.whoxy import Whoxy

logger = logging.getLogger(__name__)

Kind = Literal["domain", "company"]

MAX_COMPANIES = 3

_HIDDEN_OWNER = re.compile(
    r"privacy|private|proxy|redacted|whoisguard|withheld|not disclosed|^n/?a$", re.I
)
_MAILBOX_PROVIDERS = set(
    "gmail.com googlemail.com outlook.com hotmail.com live.com msn.com yahoo.com "
    "ymail.com aol.com icloud.com me.com mac.com proton.me protonmail.com pm.me "
    "gmx.com gmx.net mail.com zoho.com fastmail.com hey.com yandex.com tuta.com "
    "tutanota.com qq.com 163.com comcast.net verizon.net att.net".split()
)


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
        if f.payload.get("active") is not False:
            link = "its registration shows your email"
            add("domain", f.title.lower(), link, strong=True)
            shows = [str(f.payload.get(x) or "") for x in ("company", "address")]
            if shows := [x for x in shows if x and not _HIDDEN_OWNER.search(x)]:
                fact = f"Its registration shows {', '.join(shows)}"
                leads["domain", f.title.lower()].facts = [fact]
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
        parts = [facts, r.address, r.url]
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
            facts = [f.role, str(f.payload.get("person") or "")]
            facts.append(town(f.address) if f.address else "")
            lead.facts.append(f"New York register: {', '.join(filter(None, facts))}")
    whois = collect(Whoxy(), CompanyInput(company=lead.value))
    results[f"Whoxy: {lead.value}"] = whois
    link = f"WHOIS shows the company name {lead.value}"
    domains: list[Any] = whois.findings
    more = [
        OrgLead(kind="domain", value=f.title.lower(), link=link)
        for f in domains
        if f.payload.get("active") is not False
    ]
    return results, more


def org_node(state: ScanState) -> ScanState:
    """Follow the person's strong leads to companies and websites, one step."""
    leads = find_leads(state)
    results = dict(state.results)
    known = {lead.value.lower() for lead in leads}

    companies = [lead for lead in leads if lead.strong and lead.kind == "company"]
    for lead in companies[:MAX_COMPANIES]:
        logger.info("org: company lookup")
        lead.looked_up = True
        found, more = _look_up_company(lead)
        results |= found
        leads += [m for m in more if m.value not in known]
        known |= {m.value for m in more}
    return state.model_copy(update={"results": results, "org_leads": leads})
