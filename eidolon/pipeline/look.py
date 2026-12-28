"""The pages where a person must look, because the sites refuse a program."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import quote, quote_plus, urlencode

from eidolon.analysis.facts import area_records, place_key, plain_case
from eidolon.core.findings import BrokerExposure
from eidolon.core.names import fold
from eidolon.core.places import state_code
from eidolon.core.state import ScanState
from eidolon.sources.registry import resolve_name
from eidolon.utils import load_data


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
    if region and not state_code(region):
        return out  # the sites below have only people in the US
    place = ", ".join(x for x in (city, region) if x)
    name = fold(name)
    parts = {
        "dashed": quote(name.replace(" ", "-")),
        "slug": "-".join(re.findall(r"[a-z0-9]+", name.lower())),
        "quoted": quote_plus(f"{exact} {near}".strip()),
        "near": urlencode({"name": name} | ({"citystatezip": place} if place else {})),
    }
    seen = {b.domain for b in state.findings_of(BrokerExposure)}
    sites: Any = load_data("bazzell_brokers.json")
    return out | {
        s["name"]: s["search"].format(**parts)
        for s in sites
        if s.get("search") and s["domain"] not in seen
    }
