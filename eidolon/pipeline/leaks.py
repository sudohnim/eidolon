"""The leaks of a person, from the results of a scan.

One leak for each page, password and record, and one for each group of small
results. A link to a form comes only from the data files.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Iterator, Mapping
from typing import Any

from eidolon.analysis.facts import (
    _ID_NUMBERS,
    breaches_that_lost,
    is_real,
    newest_breaches,
    password_storage,
    plain_case,
    unseen_passwords,
)
from eidolon.analysis.sites import (
    ai_setting,
    deletion_url,
    register,
)
from eidolon.core.findings import (
    Account,
    Breach,
    BrokerExposure,
    Confidence,
    CorporateRecord,
    CourtRecord,
    Credential,
    Finding,
    GoogleFootprint,
    InfostealerLog,
    Paste,
    PersonRecord,
    Severity,
)
from eidolon.core.leaks import AGENT, Leak, LeakFix, Proof
from eidolon.core.places import state_code
from eidolon.core.playbooks import playbook_of
from eidolon.core.request import decision_key
from eidolon.core.state import ScanState
from eidolon.pipeline import paths as search
from eidolon.pipeline.decisions import decision_value
from eidolon.pipeline.people import Person, of_account
from eidolon.sources.registry import LABELS, resolve_name

#: the kinds of results that give no leak, and why
NO_LEAK = {
    "footprint_element": "the page that shows it gives the leak, except a PGP key",
    "phone_intel": "it says what type of number you gave, not who has it",
}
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
_FREEZE = [
    "https://www.equifax.com/personal/credit-report-services/credit-freeze/",
    "https://www.experian.com/freeze/center.html",
    "https://www.transunion.com/credit-freeze",
]
_IRS_PIN = (
    "https://www.irs.gov/identity-theft-fraud-scams/get-an-identity-protection-pin"
)
#: states whose law gives a right to delete data from any source; not only the
#: data that the person gave
_DELETION_STATES = frozenset(
    "co ct de ky md mn mt ne nh nj or ri tn tx va".split(),
)
#: the owner can change the address or the entry in these registers
_CAN_CHANGE = {"property": 60, "license": 30, "company": 30}


def leak_id(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:6]


def listed(words: Iterable[str]) -> str:
    """a, b and c"""
    every = list(dict.fromkeys(w for w in words if w))
    return " and ".join(filter(None, [", ".join(every[:-1]), *every[-1:]]))


def _some(words: Iterable[str], count: int = 5) -> str:
    every = list(dict.fromkeys(words))
    more = len(every) - count
    return listed([*every[:count], f"{more} more"] if more > 0 else every)


def make(id_: str, leak: str, fix: LeakFix, found: Iterable[Any], **more: Any) -> Leak:
    """A leak with what the comparison of two scans needs from its results."""
    results = list(found)
    sources = {s for f in results for s in f.sources or [f.provenance.source]}
    return Leak(
        id=id_,
        leak=leak,
        fix=fix,
        pages=[f.dedup_key for f in results],
        sources=sorted(sources - {""}),
        searched=sorted({f.selector.lower() for f in results} - {""}),
        **more,
    )


def _seen(f: Finding, text: str = "", url: str = "") -> Proof:
    source = f.provenance.source
    return Proof(text=text or f"{LABELS.get(source, source)}: {f.title}", url=url)


# ── Passwords and breaches ───────────────────────────────────────────────────


def _stolen_logins(state: ScanState) -> Iterator[Leak]:
    for log in state.findings_of(InfostealerLog):
        name = log.computer_name or "with no name"
        yield make(
            leak_id("malware", log.dedup_key),
            f"Malware on the computer {name} copied your saved passwords and logins",
            LeakFix(
                skill="breach-response",
                title=f"Clean the computer {name}, then change each saved password",
                how="Do not type a new password on it. Use a clean device, start with "
                "your email and your bank, and sign out of all devices. Ask your phone "
                "company for a SIM PIN",
                inputs={"computer": name, "date": log.date_compromised[:10]},
                effort=0,
            ),
            [log],
            severity=Severity.CRITICAL,
            proof=[_seen(log, f"Hudson Rock: a log of {log.date_compromised[:10]}")],
        )
    if logs := state.generic_findings("stealer_username"):
        yield make(
            leak_id("malware", "username"),
            f"Malware copied the saved logins of {len(logs)} computers, and one login "
            "on each has your username. Another person can have the same username",
            LeakFix(
                skill="breach-response",
                title="Check if one of these computers is yours",
                how="If yes, clean it before you change a password",
                inputs={"computers": [f.title for f in logs]},
                effort=1,
            ),
            logs,
            is_it_you=Confidence.UNVERIFIED,
            proof=[_seen(f) for f in logs[:5]],
        )


def _passwords(state: ScanState) -> Iterator[Leak]:
    """One leak for each site, also when several sources know the breach."""
    sites: dict[str, list[Breach | Credential]] = {}
    for c in state.findings_of(Credential):
        if c.password or c.password_hash:
            sites.setdefault(c.source_breach.lower(), []).append(c)
    records = dict(sites)
    for b in unseen_passwords(state):
        sites.setdefault(b.title.lower(), []).append(b)
    for b in filter(is_real, state.findings_of(Breach)):
        if b.title.lower() in records:
            sites[b.title.lower()].append(b)
    for key, found in sites.items():
        breaches = [f for f in found if isinstance(f, Breach)]
        leaked = [f for f in found if isinstance(f, Credential)]
        site = breaches[0].title if breaches else leaked[0].source_breach
        site = site or "an unknown site"
        year = breaches[0].breach_date[:4] if breaches else ""
        how, severity = "", Severity.MEDIUM
        if any(c.password for c in leaked):
            text = f"Your password from {site} is public in plain text"
            severity = Severity.CRITICAL
        elif leaked:
            text = f"Your password from {site} is public in a scrambled form that "
            text += "criminals can often undo"
            severity = Severity.HIGH
        elif breaches[0].payload.get("collection"):
            text = f"{site}, a collection of stolen logins from many sites, has you"
            how = "Change your email password and each password that you use twice"
            severity = Severity.HIGH
        else:
            points, stored = password_storage(breaches[0])
            text = f"{site} lost your password" + f" ({stored})" * bool(stored)
            text += f" in {year}" * bool(year)
            severity = Severity.HIGH if points > 3 else severity
        yield make(
            leak_id("password", key),
            text,
            LeakFix(
                skill="breach-response",
                title=(
                    "Change each password that you use on more than one site"
                    if how
                    else f"Change your password for {site}, and on each site with the "
                    "same one"
                ),
                how=how,
                inputs={"site": site},
                effort=1,
            ),
            found,
            severity=severity,
            proof=[_seen(f) for f in {type(f): f for f in found}.values()],
        )


def _other_breaches(state: ScanState) -> Iterator[Leak]:
    ids = breaches_that_lost(state, _ID_NUMBERS)
    if ids:
        in_us = state_code(state.location_state or "")
        abroad = state.location_state and not in_us
        yield make(
            leak_id("id-numbers"),
            f"{_some(b.title for b in ids)} lost ID numbers of their users, so "
            "somebody can open credit in your name",
            LeakFix(
                skill="breach-response",
                title="Freeze your credit",
                how=(
                    "Ask the credit agencies of your country"
                    if abroad
                    else "It is free, and it takes a few minutes at each of the three "
                    "agencies. A PIN of the IRS stops a false tax return"
                ),
                inputs=(
                    {} if abroad else {"forms": [*_FREEZE, *[_IRS_PIN] * bool(in_us)]}
                ),
                effort=3,
            ),
            ids,
            severity=Severity.HIGH,
            proof=[_seen(b) for b in ids[:5]],
        )
    known = {page for leak in _passwords(state) for page in leak.pages}
    known |= {b.dedup_key for b in ids}
    rest: list[Any] = [b for b in newest_breaches(state) if is_real(b)]
    rest += state.findings_of(Credential) + state.findings_of(Paste)
    rest = [f for f in rest if f.dedup_key not in known]
    if rest:
        names = [getattr(f, "source_breach", "") or f.title for f in rest]
        yield make(
            leak_id("breaches"),
            f"{_some(names)} leaked your email address and other data",
            LeakFix(
                skill="breach-response",
                title="Turn on the alerts for new breaches, and expect false emails",
                how="No change removes this data",
                inputs={"form": "https://haveibeenpwned.com/NotifyMe"},
                effort=1,
            ),
            rest,
            severity=Severity.LOW,
            proof=[_seen(f, url=getattr(f, "url", "")) for f in rest[:5]],
        )


# ── Profiles and accounts ────────────────────────────────────────────────────


def shown_facts(person: Person) -> dict[str, str]:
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
    return listed(f"{_facet(k, v)} ({v})" for k, v in facts.items())


def _facet(facet: str, shown: str) -> str:
    if facet == "contact" and not ("@" in shown and re.search(r"\+\d", shown)):
        return "your email address" if "@" in shown else "your phone number"
    return FACETS[facet]


def page_id(key: str) -> str:
    return leak_id("page", key)


def ask(key: str, found: list[Any], leak: str, *values: str, **more: Any) -> Leak:
    """The user must say first if the results are about them."""
    values = tuple(filter(None, values)) or tuple(
        {decision_key(v): v for f in found if (v := decision_value(f))}.values()
    )
    return make(
        leak_id("undecided", key),
        leak,
        LeakFix(
            skill="confirm-identity",
            title=(
                "Say if this is about you"
                if len(values) < 2
                else "Say which of these are about you"
            ),
            inputs={"values": list(values)},
            effort=1,
        ),
        found,
        status="undecided",
        is_it_you=found[0].confidence,
        **more,
    )


def _accounts(state: ScanState, opens: Mapping[str, int]) -> Iterator[Leak]:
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
                proof=[_seen(a, _matches(a) or text, a.url)],
            )
        elif a.title == "Website":
            yield make(
                leak_id("ask", a.dedup_key, ""),
                f"The website {a.url} shows {facts_text(facts) or 'your name'}",
                website_fix(a),
                [a],
                is_it_you=a.confidence,
                proof=[_seen(a, "Your website, or a page about you", a.url)],
            )
        elif facts:
            yield make(
                page_id(a.dedup_key),
                text,
                LeakFix(
                    skill="profile-cleanup",
                    title=f"Remove {listed(_facet(*f) for f in facts.items())} from "
                    f"{a.platform}",
                    inputs={
                        "site": a.platform,
                        "page": a.url,
                        "facts": [f"{k}: {v}" for k, v in facts.items()],
                    },
                    done_by=AGENT,
                    days=1,
                ),
                [a],
                is_it_you=a.confidence,
                severity=Severity.HIGH if "contact" in facts else Severity.MEDIUM,
                proof=[_seen(a, text, a.url)],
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
            f"{_some(sorted(sites))} {'has' if len(sites) == 1 else 'have'} an account "
            "of yours. Each account can leak later",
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
            severity=Severity.LOW,
            proof=[_seen(a, f"{a.platform}: an account", a.url) for a in plain[:5]],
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
            proof=[_seen(a, _matches(a) or a.platform, a.url) for a in unsure[:5]],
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
            severity=Severity.LOW,
            proof=[
                _seen(a, f"{a.platform}: an account", a.url)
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
                proof=[_seen(a, f"{a.platform}: the form for a lost password")],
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


def _google(state: ScanState) -> Iterator[Leak]:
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
                proof=[_seen(g, "Your public Google profile", g.maps_url)],
            )


# ── Broker sites and registers ───────────────────────────────────────────────


def deletion_right(place: str) -> str:
    code = state_code(place)
    if code == "ca":
        return "The law of California (CCPA) gives you this right"
    if code in _DELETION_STATES:
        return "The law of your state gives you this right"
    if code:
        return "Your state has no such law, but many sites do it when you ask"
    if place:
        return "In the EU, the EEA and the UK, the law (GDPR) gives you this right"
    return "Your rights depend on your place: add it to the next scan"


def deletion_request(place: str, write_to: str) -> str:
    """The email to a site. It has the names of the fields, not their values."""
    code = state_code(place)
    right = ""
    if code == "ca":
        right = "The California Consumer Privacy Act (CCPA) gives me this right.\n"
    elif code in _DELETION_STATES:
        right = "The privacy law of my state gives me this right.\n"
    return (
        f"To: {write_to or '{privacy address of the site}'}\n"
        "Subject: Request to delete my personal data\n\n"
        "Please delete my personal data, and do not sell or share it.\n"
        "My page: {page link}\nMy name: {name}\n"
        f"{right}Please confirm when it is done.\n"
    )


def _broker_fix(state: ScanState, found: list[BrokerExposure]) -> LeakFix:
    place = state.location_state or ""
    sites = listed(dict.fromkeys(b.broker or b.domain for b in found))
    pages = [r.url for b in found for r in b.records if r.url]
    playbook = playbook_of(found[0].domain)
    return LeakFix(
        skill="broker-optout",
        title=f"Ask {sites} to remove your page",
        how="Give only the data that the page already shows, and a separate email "
        "address. The site can keep your data for other buyers, such as the police",
        inputs={
            "site": sites,
            "pages": pages,
            "form": found[0].opt_out_url,
            "playbook": playbook.site if playbook else "",
            "law": deletion_right(place),
            # one request to all registered data brokers
            **(
                {"drop": "https://privacy.ca.gov/drop/"}
                if state_code(place) == "ca"
                else {}
            ),
        },
        done_by=AGENT,
        effort=3,
        days=max(search.optout_days(b.domain) for b in found),
    )


def _brokers(state: ScanState) -> Iterator[Leak]:
    # one form can cover several sites
    forms: dict[str, list[BrokerExposure]] = {}
    for b in state.findings_of(BrokerExposure):
        if b.confidence in (Confidence.PROBABLE, Confidence.CONFIRMED):
            forms.setdefault(search.optout_key(b), []).append(b)
            continue
        values = [r.url or next(iter(r.addresses), "") for r in b.records]
        yield ask(
            b.dedup_key,
            [b],
            _sells([b]).replace("about you", "that can be about you"),
            *values,
            severity=Severity.MEDIUM,
            proof=_people_on(b),
        )
    for form, found in forms.items():
        yield make(
            leak_id("optout", form, ""),
            _sells(found),
            _broker_fix(state, found),
            found,
            is_it_you=found[0].confidence,
            severity=Severity.HIGH,
            proof=[p for b in found for p in _people_on(b)][:5],
        )


def _sells(found: list[BrokerExposure]) -> str:
    sites = dict.fromkeys(b.broker or b.domain for b in found)
    points = dict.fromkeys(p.replace("_", " ") for b in found for p in b.data_points)
    text = f"{listed(sites)} {'sells' if len(sites) == 1 else 'sell'} a page about you"
    return text + f" with your {listed(points)}" * bool(points)


def _people_on(b: BrokerExposure) -> list[Proof]:
    return [
        _seen(b, ", ".join(filter(None, [r.name, r.age, *r.addresses[:2]])), r.url)
        for r in b.records[:3]
    ] or [_seen(b)]


def _records(state: ScanState) -> Iterator[Leak]:
    """Entries in public registers, one question for each address."""
    records: list[Any] = [
        *state.findings_of(PersonRecord),
        *state.findings_of(CourtRecord),
        *state.findings_of(CorporateRecord),
        *state.generic_findings("phone_record"),
    ]
    same: dict[str, list[Any]] = {}
    unsure = []
    for f in records:
        if f.confidence in (Confidence.PROBABLE, Confidence.CONFIRMED):
            yield _record(f)
        elif f.confidence == Confidence.UNVERIFIED:
            unsure.append(f)
        else:
            key = decision_key(decision_value(f)) or f.dedup_key
            same.setdefault(key, []).append(f)
    for key, found in same.items():
        texts = [_record_text(f) for f in found]
        yield ask(
            key,
            found,
            f"{texts[0].rstrip('.')}. It can be about you",
            severity=found[0].severity,
            proof=[_seen(f, t, _url(f)) for f, t in zip(found, texts)][:5],
        )
    if unsure:
        yield ask(
            "records",
            unsure,
            f"{len(unsure)} public records have your name, but nothing else matches",
            severity=Severity.INFO,
            proof=[_seen(f, _record_text(f), _url(f)) for f in unsure[:5]],
        )


def _url(f: Finding) -> str:
    return getattr(f, "url", "") or str(f.payload.get("url") or "")


def _record_text(f: Any) -> str:
    if isinstance(f, PersonRecord):
        shows = plain_case(f.shows) or f.person
        return f"{f.register_name} shows {f.person}: {shows}"
    if isinstance(f, CourtRecord):
        return f"A court record shows the case {f.case_name or f.docket_number}"
    if isinstance(f, CorporateRecord):
        role = f" as {f.role}" if f.role else ""
        return f"A company register shows your name{role} at {f.company_name}"
    where = f.payload.get("address")
    return (
        f"{f.payload.get('register_name')} shows your phone number with "
        + ", ".join(filter(None, [f.title, where]))
    )


def _record(f: Any) -> Leak:
    kinds = {"court_record": "court", "corporate_record": "company"}
    name = getattr(f, "register_name", "") or f.payload.get("register_name", "")
    about = register(name, kinds.get(f.kind, ""))
    days = _CAN_CHANGE.get(about["kind"])
    return make(
        page_id(f.dedup_key),
        _record_text(f),
        LeakFix(
            skill="public-record",
            title=(
                f"Change what {name or 'the register'} shows"
                if days
                else f"Prevent the next entry in {name or 'the register'}"
            ),
            how=about.get("change", ""),
            inputs={
                k: v
                for k, v in {"register": name, "url": _url(f), **about}.items()
                if v and k != "change"
            },
            effort=4,
            days=days,
        ),
        [f],
        is_it_you=f.confidence,
        severity=Severity.HIGH if getattr(f, "address", "") else Severity.LOW,
        proof=[_seen(f, _record_text(f), _url(f))],
    )


def _phone_and_keys(state: ScanState) -> Iterator[Leak]:
    for f in state.generic_findings("phone_complaints"):
        yield make(
            page_id(f.dedup_key),
            f"People complain about calls that show {f.selector or 'your number'}",
            LeakFix(
                skill="public-record",
                title="If you did not make the calls, tell your phone company",
                how="Somebody shows your number in place of their own. The FCC takes "
                "a complaint too",
                inputs={"form": "https://consumercomplaints.fcc.gov"},
                effort=1,
            ),
            [f],
            proof=[_seen(f, f.title, "https://consumercomplaints.fcc.gov")],
        )
    keys = [
        f
        for f in state.generic_findings("footprint_element")
        if f.provenance.source == "pgp"
    ]
    if keys:
        yield make(
            leak_id("pgp"),
            f"A server for PGP keys shows {_some(f.title for f in keys)} next to your "
            "email",
            LeakFix(
                skill="public-record",
                title="Make the next PGP key without your name",
                how="This server keeps each key. The server keys.openpgp.org shows "
                "an address only after your OK",
                inputs={"page": "https://keyserver.ubuntu.com"},
                effort=4,
            ),
            keys,
            is_it_you=Confidence.POSSIBLE,
            severity=Severity.LOW,
            proof=[_seen(f) for f in keys[:5]],
        )


# ── Domains and archives ─────────────────────────────────────────────────────


def whois_fix(f: Finding) -> LeakFix:
    return LeakFix(
        skill="public-record",
        title=f"Turn on WHOIS privacy for {f.title}",
        how="Do it at your registrar. Old copies of the entry stay for sale",
        inputs={
            "domain": f.title,
            "registrar": str(f.payload.get("registrar") or ""),
        },
        days=1,
    )


def _domains(state: ScanState) -> Iterator[Leak]:
    for f in state.generic_findings("registered_domain"):
        address = f.payload.get("address")
        proof = [_seen(f, f"Whoxy: {f.title}, until {f.payload.get('expiry_date')}")]
        if f.payload.get("active") is False:
            yield make(
                leak_id("expired", f.dedup_key),
                f"Your old domain {f.title} ended. Another person can register it and "
                "get the email that people still send to it",
                LeakFix(
                    skill="public-record",
                    title=f"Remove the email addresses of {f.title} from each account",
                    how="Or register the domain again",
                    inputs={"domain": f.title},
                    effort=4,
                ),
                [f],
                proof=proof,
            )
        else:
            shows = f"your address, {address}" if address else "your email address"
            yield make(
                leak_id("whois", f.dedup_key, ""),
                f"The register of domains shows {shows}, for {f.title}",
                whois_fix(f),
                [f],
                severity=Severity.HIGH if address else Severity.LOW,
                proof=proof,
            )


def _archives(state: ScanState) -> Iterator[Leak]:
    if pages := state.generic_findings("web_presence"):
        yield make(
            leak_id("archives"),
            f"Common Crawl has copies of {_some(f.title for f in pages)}. Companies "
            "train AI models with it",
            LeakFix(
                skill="search-removal",
                title="Stop new copies of your pages",
                how="On your own website, block CCBot in robots.txt. The copies that "
                "exist stay",
                inputs={
                    "pages": [f.title for f in pages],
                    "form": "https://commoncrawl.org/faq",
                },
                effort=4,
            ),
            pages,
            severity=Severity.LOW,
            proof=[
                _seen(f, f"{f.payload.get('capture_count', 0)} copies of {f.title}")
                for f in pages[:5]
            ],
        )


def leaks_of(state: ScanState, opens: Mapping[str, int] | None = None) -> list[Leak]:
    """The leaks that the results show, without the private facts of the user.
    ``opens`` has the number of new paths, if the user says that a page is theirs."""
    makers = (
        *(_stolen_logins, _passwords, _other_breaches, _google),
        *(_brokers, _records, _phone_and_keys, _domains, _archives),
    )
    accounts = list(_accounts(state, opens or {}))
    return accounts + [leak for maker in makers for leak in maker(state)]
