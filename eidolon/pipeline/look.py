"""The pages where a person must look, because the sites refuse a program."""

from __future__ import annotations

import re
from urllib.parse import quote, quote_plus, urlencode

from eidolon.analysis.facts import area_records
from eidolon.core.findings import BrokerExposure
from eidolon.core.names import fold
from eidolon.core.places import STATES, state_code
from eidolon.core.playbooks import playbook_of, playbooks, rank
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
    queries = [
        ("Google", f"{exact} {near}"),
        *((f"Google, with {e}", f'{exact} "{e}"') for e in list(employers)[:3]),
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
    first, last = name.split()[0], name.split()[-1]
    code = state_code(region)
    full = next((x for x, short in STATES.items() if short == code), "")
    # a state comes before its city, and a city without a state is no place
    path = [name, full, *([city] if full else [])]
    parts = {
        "dashed": quote(name.replace(" ", "-")),
        "slug": _slug(name),
        "first": quote(first),
        "last": quote(last),
        "initial": _slug(last)[:1],
        "quoted": quote_plus(exact),
        "city": _slug(city) if code else "",
        "state": code,
        "state_name": _slug(full),
        "path": "/".join(_slug(x, "+") for x in path if x),
        "split": urlencode({"first": first, "last": last, "citystatezip": place}),
        "near": urlencode({"name": name} | ({"citystatezip": place} if place else {})),
    }
    places = [region, *state.known.past_places]
    lived = {state_code(x.rpartition(",")[2]) for x in places} - {""}
    books = [
        p
        for p in playbooks().values()
        if p.search
        and not p.broken
        and (not (p.states and lived) or lived & {*p.states})
    ]
    every = {p.site: p for p in sorted(books, key=rank)}
    # the city of today is in no other state
    past = parts | {"city": ""}
    return {
        s: _link(p.search, parts if code in (p.states or [code]) else past)
        for s, p in every.items()
    }


def _link(search: str, parts: dict[str, str]) -> str:
    """Without the place, the link leads to all people with the name."""
    missing = "|".join(x for x in ("city", "state", "state_name") if not parts[x])
    cut = rf"[/_-]?\{{({missing})\}}.*" if missing else "$^"
    return re.sub(cut, "", search).format(**parts)


def _slug(text: str, between: str = "-") -> str:
    return between.join(re.findall(r"[a-z0-9]+", fold(text).lower()))
