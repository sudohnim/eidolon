"""Leaks from the profiles and the accounts of the person."""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping

from eidolon.analysis.sites import ai_setting, deletion_url
from eidolon.core.findings import (
    Account,
    Confidence,
    Finding,
    GoogleFootprint,
    Severity,
)
from eidolon.core.leaks import AGENT, Leak, LeakFix
from eidolon.core.state import ScanState
from eidolon.pipeline import paths as search
from eidolon.pipeline.groups import Sketch, of_account
from eidolon.pipeline.leaks.common import (
    ask,
    leak_id,
    listed,
    make,
    page_id,
    seen,
    some,
)
from eidolon.sources.registry import resolve_name

FACETS = {
    "name": "your real name",
    "contact": "your email and phone number",
    "address": "your address",
    "place": "your place",
    "employer": "your employer",
    "school": "your school",
    "relatives": "your relatives",
    "age": "your birth date",
    "picture": "your picture",
    "link": "the links to your other pages",
    "username": "your username",
}

#: page part -> the fields of a GitHub profile
GITHUB = {
    "name": ["name"],
    "place": ["location"],
    "employer": ["company", "bio"],
    "link": ["blog", "twitter_username"],
}

_JOINS = "A stranger can join these facts with other pages, and learn more about you"


def shown_facts(person: Sketch) -> dict[str, str]:
    """facet -> what a profile shows"""
    profile = person.finding.payload.get("profile") or {}
    places = profile.get("location") or profile.get("city")
    facts = {
        "name": person.name if " " in person.name.strip() else "",
        "contact": ", ".join(sorted(person.contacts)),
        "place": str(places or "") if person.places else "",
        "employer": str(profile.get("company") or "") if person.jobs else "",
        "school": str(profile.get("school") or "") if person.school else "",
        "age": str(person.born or ""),
    }
    return {facet: shown for facet, shown in facts.items() if shown}


def facts_text(facts: dict[str, str]) -> str:
    return listed(f"{facet_text(k, v)} ({v})" for k, v in facts.items())


def facet_text(facet: str, shown: str) -> str:
    if facet == "contact" and not ("@" in shown and re.search(r"\+\d", shown)):
        return "your email address" if "@" in shown else "your phone number"
    return FACETS[facet]


def accounts(state: ScanState, opens: Mapping[str, int]) -> Iterator[Leak]:
    people = {p.key: p.person for p in search.pages(state, resolve_name(state) or "")}
    plain, unsure = [], []
    accounts = [
        a for a in state.findings_of(Account) if not a.payload.get("other_person")
    ]
    for a in accounts:
        person = people.get(a.dedup_key)
        facts = shown_facts(person) if person else {}
        text = f"{a.platform} shows {facts_text(facts)}"
        if a.confidence == Confidence.UNVERIFIED and not a.active:
            unsure.append(a)
        elif a.confidence == Confidence.POSSIBLE and not a.active:
            text = text if facts else f"{a.platform} has a page"
            yield ask(
                a.dedup_key,
                [a],
                f"{text}. It can be yours",
                severity=Severity.LOW,
                proof=[seen(a, _matches(a) or text, a.url)],
            )
        elif a.title == "Website":
            yield make(
                leak_id("ask", a.dedup_key, ""),
                f"The website {a.url} shows {facts_text(facts) or 'your name'}",
                website_fix(a),
                [a],
                harm=_JOINS,
                is_it_you=a.confidence,
                proof=[seen(a, "Your website, or a page about you", a.url)],
            )
        elif facts:
            what = [facet_text(*f) for f in facts.items()]
            on_github = facts if a.platform == "GitHub" else {}
            inputs: dict[str, str | list[str]] = {
                "site": a.platform,
                "page": a.url,
                "facts": [f"{k}: {v}" for k, v in facts.items()],
            }
            if fields := [x for k in on_github for x in GITHUB.get(k, [])]:
                inputs["github"] = fields
            yield make(
                page_id(a.dedup_key),
                text,
                LeakFix(
                    skill="profile-cleanup",
                    title=f"Remove {listed(what)} from {a.platform}",
                    inputs=inputs,
                    done_by=AGENT,
                    days=1,
                ),
                [a],
                harm=_JOINS,
                is_it_you=a.confidence,
                severity=Severity.HIGH if "contact" in facts else Severity.MEDIUM,
                proof=[seen(a, text, a.url)],
            )
        else:
            plain.append(a)
    yield from _recovery(accounts)
    yield from _ai_training([a for a in accounts if _is_yours(a)])
    shown = {a.platform for a in accounts if a not in plain and a not in unsure}
    if plain := [a for a in plain if a.platform not in shown]:
        sites = {a.platform: deletion_url(a.platform) or a.url for a in plain}
        yield make(
            leak_id("accounts"),
            f"{some(sorted(sites))} {'has' if len(sites) == 1 else 'have'} an account "
            "of yours",
            LeakFix(
                skill="account-delete",
                title="Delete the accounts that you do not use",
                how="Save what you want to keep first. In the accounts that you keep, "
                "turn on two-step login with an app",
                inputs={
                    "sites": [
                        f"{site}: {url}" if url else site
                        for site, url in sorted(sites.items())
                    ]
                },
                done_by=AGENT,
                effort=5,
                days=30,
            ),
            plain,
            harm="Each account can leak your data later",
            severity=Severity.LOW,
            proof=[seen(a, f"{a.platform}: an account", a.url) for a in plain[:5]],
        )
    if unsure:
        # the answer with the most effect first
        unsure.sort(
            key=lambda a: (
                -opens.get(a.dedup_key, 0),
                -len(shown_facts(of_account(a))),
                -len(a.payload.get("matches", [])),
            )
        )
        yield ask(
            "pages",
            unsure,
            f"{len(unsure)} pages have your username or your name. Each one can belong "
            "to another person",
            severity=Severity.INFO,
            proof=[seen(a, _matches(a) or a.platform, a.url) for a in unsure[:5]],
        )


def _is_yours(a: Account) -> bool:
    return a.active or a.confidence in (Confidence.PROBABLE, Confidence.CONFIRMED)


def _matches(finding: Finding) -> str:
    same = finding.payload.get("matches", [])
    return f"{finding.title} matches you: {', '.join(same)}" if same else ""


def _ai_training(accounts: list[Account]) -> Iterator[Leak]:
    settings = {a.platform: s for a in accounts if (s := ai_setting(a.platform))}
    if settings:
        yield make(
            leak_id("ai-training"),
            f"{listed(sorted(settings))} can train AI models with your posts, or give "
            "them to a company that does",
            LeakFix(
                skill="profile-cleanup",
                title="Turn off the AI training",
                how="A setting stops new training only",
                inputs={"settings": [f"{k}: {v}" for k, v in sorted(settings.items())]},
                done_by=AGENT,
                effort=1,
            ),
            [a for a in accounts if a.platform in settings],
            harm="A model that learned from your posts cannot forget them",
            severity=Severity.LOW,
            proof=[
                seen(a, f"{a.platform}: an account", a.url)
                for a in accounts
                if a.platform in settings
            ][:5],
        )


def _recovery(accounts: list[Account]) -> Iterator[Leak]:
    for a in accounts:
        if hints := a.payload.get("recovery"):
            yield make(
                leak_id("recovery", a.dedup_key),
                f"{a.platform} shows {listed(hints)} to each person who types "
                f"{a.selector or 'your email'} in its form for a lost password",
                LeakFix(
                    skill="profile-cleanup",
                    title=f"Turn off the hint of {a.platform}, or delete the account",
                    how="Look in the security settings for the protection of the "
                    "password reset",
                    inputs={"site": a.platform, "form": deletion_url(a.platform)},
                    days=1,
                ),
                [a],
                harm="A stranger learns that you have this account, and a part of "
                "your other email or phone number",
                proof=[seen(a, f"{a.platform}: the form for a lost password")],
            )


def website_fix(a: Account) -> LeakFix:
    return LeakFix(
        skill="search-removal",
        title=f"Remove yourself from the website {a.url}",
        how="If it is not your website, write to the owner",
        inputs={"page": a.url},
        done_by=AGENT,
        effort=6,
        days=14,
    )


def google(state: ScanState) -> Iterator[Leak]:
    for g in state.findings_of(GoogleFootprint):
        facts = {
            f"the name {g.account_name}": g.account_name,
            "your picture": g.photo_url,
            f"{g.maps_entries} reviews and photos on Maps": g.maps_entries,
            f"the name {g.games_name} in Play Games": g.games_name,
            "your calendar": g.public_calendar,
        }
        if shown := [text for text, found in facts.items() if found]:
            yield make(
                page_id(g.dedup_key),
                f"Google shows {listed(shown)} to each person who has "
                f"{g.selector or 'your email'}",
                LeakFix(
                    skill="profile-cleanup",
                    title="Hide or change what your Google account shows",
                    inputs={
                        "site": "Google",
                        "page": "https://myaccount.google.com/profile",
                        "maps": g.maps_url,
                        "facts": shown,
                    },
                    done_by=AGENT,
                    days=1,
                ),
                [g],
                harm="A stranger who has only your email can learn who you are",
                proof=[seen(g, "Your public Google profile", g.maps_url)],
            )
