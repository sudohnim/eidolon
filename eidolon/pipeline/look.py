"""The pages where a person must look, because the sites refuse a program."""

from __future__ import annotations

import re
from urllib.parse import quote, quote_plus, urlencode

from eidolon.analysis.facts import area_records, place_key, plain_case
from eidolon.core.findings import BrokerExposure
from eidolon.core.names import fold
from eidolon.core.places import state_code
from eidolon.core.playbooks import playbook_of, playbooks
from eidolon.core.state import ScanState
from eidolon.sources.registry import resolve_name


def places_to_look(state: ScanState) -> dict[str, str]:
    """label -> the link of a search for this person."""
    name = resolve_name(state)
    if not name:
        return {}
    city, region = state.location_city or "", state.location_state or ""
    near = city or region
    exact = f'"{name}"'
    records = area_records(state)
    employers = dict.fromkeys(
        job.rpartition(" at ")[2]
        for r in records
        for job in r.jobs
        if not re.search("^(property )?owner", job, re.I)
    )
    homes = {place_key(r): r for r in reversed(records) if r.address}
    streets = [r.address.split(",")[0] for r in reversed(homes.values())]
    queries = [
        ("Google", f"{exact} {near}"),
        *((f"Google, with {e}", f'{exact} "{e}"') for e in list(employers)[:3]),
        *((f"Google, for {plain_case(s)}", f'"{s}"') for s in streets[:2]),
        ("LinkedIn, through Google", f"site:linkedin.com/in {exact} {near}"),
        ("PDF files, through Google", f"{exact} {near} filetype:pdf"),
    ]
    out = {
        label: f"https://www.google.com/search?{urlencode({'q': q.strip()})}"
        for label, q in queries
    }
    brokers = state.findings_of(BrokerExposure)
    seen = {p.site for b in brokers if (p := playbook_of(b.domain))}
    links = {s: link for s, link in site_links(state).items() if s not in seen}
    return out | {playbooks()[s].name: link for s, link in links.items()}


def site_links(state: ScanState) -> dict[str, str]:
    """site -> the link of a search for this person."""
    name = resolve_name(state) or ""
    city, region = state.location_city or "", state.location_state or ""
    # these sites have only people in the US
    if not name or (region and not state_code(region)):
        return {}
    place = ", ".join(x for x in (city, region) if x)
    exact = f'"{name}" {city or region}'.strip()
    name = fold(name)
    parts = {
        "dashed": quote(name.replace(" ", "-")),
        "slug": "-".join(re.findall(r"[a-z0-9]+", name.lower())),
        "quoted": quote_plus(exact),
        "near": urlencode({"name": name} | ({"citystatezip": place} if place else {})),
    }
    every = {p.site: p for p in playbooks().values() if p.search}
    return {site: p.search.format(**parts) for site, p in every.items()}
