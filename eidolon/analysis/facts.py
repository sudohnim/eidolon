"""What the findings say about the target: facts, risks, score and summary."""

from __future__ import annotations

import re
from collections import Counter
from datetime import datetime, timezone
from typing import Any

from eidolon.analysis.normalize import _clean_addresses, _clean_handles
from eidolon.core.findings import (
    Account,
    Breach,
    BrokerExposure,
    Confidence,
    Credential,
    Finding,
    GoogleFootprint,
    InfostealerLog,
    PersonRecord,
    PhoneIntel,
    confidence_rank,
)
from eidolon.core.state import ScanState, WhatIsKnown
from eidolon.utils import counted

#: numbers that open credit; a partial number does not
_ID_NUMBERS = r"^(?!partial).*(social security|government|passport|driver|tax id)"


#: how a site stored its passwords -> (points in the score, words for the report)
_STORAGE = {
    "plaintext": (5, "in plain text"),
    "easytocrack": (3, "easy to crack"),
    "hardtocrack": (1, "hard to crack"),
}
_UNKNOWN_STORAGE = (3, "")


def password_storage(breach: Breach) -> tuple[int, str]:
    risk = str(breach.payload.get("password_risk", ""))
    return _STORAGE.get(risk, _UNKNOWN_STORAGE)


def is_real(breach: Breach) -> bool:
    return not breach.payload.get("fabricated")


def breaches_that_lost(state: ScanState, what: str) -> list[Breach]:
    """Breaches with this kind of data, newest first."""
    return [
        b
        for b in filter(is_real, newest_breaches(state))
        if any(re.search(what, d, re.I) for d in b.data_classes)
    ]


def unseen_passwords(state: ScanState) -> list[Breach]:
    """Breaches that lost a password which this scan does not have, worst first."""
    seen = {
        c.source_breach.lower()
        for c in state.findings_of(Credential)
        if c.password or c.password_hash
    }
    lost = breaches_that_lost(state, "password")
    unseen = [b for b in lost if b.title.lower() not in seen]
    return sorted(unseen, key=lambda b: -password_storage(b)[0])


def broker_pages(state: ScanState) -> list[BrokerExposure]:
    """The broker pages that can show the target."""
    pages = state.findings_of(BrokerExposure)
    return [b for b in pages if b.confidence != Confidence.UNVERIFIED]


def _state_top_risks(state: ScanState) -> list[str]:
    """Up to five risks, worst first, each one from findings of this scan."""

    def listed(names: set[str] | list[str]) -> str:
        shown = names if isinstance(names, list) else sorted(filter(None, names))
        more = f" and {len(shown) - 3} more" if len(shown) > 3 else ""
        return ", ".join(shown[:3]) + more

    risks = []
    if logs := state.findings_of(InfostealerLog):
        risks.append(
            "Someone could sign in to your accounts: malware on "
            f"{counted(len(logs), 'computer')} copied the saved passwords and logins."
        )
    creds = state.findings_of(Credential)
    clear = {c.source_breach for c in creds if c.password}
    hashed = {c.source_breach for c in creds if c.password_hash} - clear
    if clear:
        risks.append(
            f"Someone could try your password from {listed(clear)} on your other "
            "accounts. It is public in plain text."
        )
    if hashed:
        risks.append(
            f"Someone could crack your password from {listed(hashed)}. A scrambled "
            "copy of it is public."
        )
    lost = unseen_passwords(state)
    passwords = [b.title for b in lost]
    if passwords:
        plain = sum(password_storage(b)[1] == "in plain text" for b in lost)
        who, how = "These sites lost the passwords of their", f"{plain} of them "
        if len(lost) == 1:
            who, how = "This site lost the passwords of its", ""
        risks.append(
            f"Someone could try your password from {listed(passwords)} on your other "
            f"accounts. {who} users" + (f", {how}in plain text." if plain else ".")
        )
    ids = [b.title for b in breaches_that_lost(state, _ID_NUMBERS)]
    if ids:
        risks.append(
            f"Someone could open credit in your name: {listed(ids)} lost ID numbers "
            "of their users."
        )
    if records := area_records(state):
        sure = records[0].confidence == Confidence.CONFIRMED
        doubt = "" if sure else ", if this record is yours"
        places = {place_key(r) for r in records if r.address}
        risks.append(
            f"Someone could look up your name and get {len(places)} addresses in your "
            "area. Most belong to other people with your name, so check if yours is "
            "in the list."
            if not sure and len(places) > 3
            else f"Someone could look up your name in {records[0].register_name} and "
            f"get {plain_case(records[0].shows)}{doubt}."
        )
    if listed_phone := state.generic_findings("phone_record"):
        risks.append(
            f"Someone could search your phone number and get the name "
            f"{listed_phone[0].title}, if the number is still theirs."
        )
    if brokers := broker_pages(state):
        points = {p.replace("_", " ") for b in brokers for p in b.data_points}
        what = f", with details such as {listed(points)}" if points else ""
        sites = listed({b.broker for b in brokers})
        risks.append(f"Someone could find you on {sites}{what}.")
    today = datetime.now(timezone.utc).date().isoformat()
    expired = {
        d.payload["domain"]
        for d in state.generic_findings("registered_domain")
        if "" < d.payload.get("expiry_date", "") < today
    }
    if expired:
        risks.append(
            f"Someone could register your old domain {listed(expired)} and receive "
            "email that people still send to it."
        )
    leaks = [b for b in state.findings_of(Breach) if is_real(b) and not b.is_spam_list]
    if names := {b.title for b in leaks} - clear - hashed - {*passwords, *ids}:
        risks.append(
            f"Someone could write a convincing fake email with your data from the "
            f"{listed(names)} breach{'es' * (len(names) > 1)}."
        )
    return risks[:5]


def _active_accounts(state: ScanState) -> list[str]:
    """Platforms with an account that is confirmed or shows the target."""
    found = (
        f.platform
        for f in state.findings_of(Account)
        if f.platform
        and (f.active or confidence_rank(f.confidence) >= confidence_rank("probable"))
    )
    return list(dict.fromkeys(found))


def newest_breaches(state: ScanState) -> list[Breach]:
    return sorted(state.findings_of(Breach), key=lambda b: b.breach_date, reverse=True)


#: data that harms a person most, in this order
_WORST_DATA = ("password", _ID_NUMBERS, "physical address", "phone number", "birth")


def _harm(breach: Breach) -> int:
    if not is_real(breach):
        return -1
    lost = [
        any(re.search(w, d, re.I) for d in breach.data_classes) for w in _WORST_DATA
    ]
    points = password_storage(breach)[0] if lost[0] else 0
    return points + 6 * lost[1] + 2 * lost[2] + lost[3] + lost[4]


def worst_breaches(state: ScanState) -> list[Breach]:
    return sorted(newest_breaches(state), key=_harm, reverse=True)


def lost_data(breach: Breach) -> str:
    """What the site lost, worst first: "passwords in plain text, names"."""

    def rank(data: str) -> int:
        hits = (n for n, w in enumerate(_WORST_DATA) if re.search(w, data, re.I))
        return next(hits, len(_WORST_DATA))

    words = []
    for data in sorted(breach.data_classes, key=rank):
        if data.lower() == "email addresses":
            continue
        word = data if data[1:2].isupper() else data[:1].lower() + data[1:]
        if data.lower() == "passwords":
            word = f"{word} {password_storage(breach)[1]}".strip()
        words.append(word)
    more = f" and {len(words) - 4} more" if len(words) > 5 else ""
    lost = ", ".join(words[:4] if more else words) + more
    return ". ".join(filter(None, [lost, breach.payload.get("note")]))


def _addresses(state: ScanState) -> list[str]:
    """Street addresses in leaked records, domain registrations and brokers."""
    # two people on one broker site: no way to tell which one is the target
    single = [b.records[0] for b in broker_pages(state) if len(b.records) == 1]
    return _clean_addresses(
        [address for record in single for address in record.addresses]
        + [c.address for c in state.findings_of(Credential)]
        + [
            d.payload.get("address")
            for d in state.generic_findings("registered_domain")
        ]
    )


def confirmed_usernames(state: ScanState) -> list[str]:
    """Usernames on profiles that are proven to belong to the target."""
    return [
        a.payload["profile"]["username"]
        for a in state.findings_of(Account)
        if a.confidence == Confidence.CONFIRMED
        and (a.payload.get("profile") or {}).get("username")
    ]


def _handles(state: ScanState) -> list[str]:
    leaked = [c.username for c in state.findings_of(Credential)]
    return _clean_handles(leaked + confirmed_usernames(state))


def plain_case(text: str) -> str:
    """12-34 31ST AVE, ASTORIA, NY -> 12-34 31st Ave, Astoria, NY"""
    text = re.sub(r"\b(?!LLC|USA|INC)[A-Z]{3,}\b", lambda m: m[0].capitalize(), text)
    text = re.sub(r"\b\d+(ST|ND|RD|TH)\b", lambda m: m[0].lower(), text)
    return re.sub(r"\b(ST|RD|DR|LN|PL)\b", lambda m: m[0].capitalize(), text)


def place_key(record: PersonRecord) -> str:
    """The numbers of an address: "St" and "Street" are the same, and so are the
    house numbers "12-34" and "1234", but 5th St and 6th St are not."""
    address = re.sub(r"^(\d+)-(\d+)\b", r"\1\2", record.address)
    numbers = re.findall(r"\d+", address)
    return " ".join(numbers) if len(numbers) > 1 else record.address


def area_records(state: ScanState) -> list[PersonRecord]:
    """Register entries with the target's name in the target's area."""
    records = state.findings_of(PersonRecord)
    known = [r for r in records if r.confidence != Confidence.UNVERIFIED]
    seen = {(place_key(r), r.register_name) for r in known if r.address}
    # an address in several registers is less likely to be a stranger's
    registers = Counter(place for place, _ in seen)
    return sorted(
        known,
        key=lambda r: (
            -confidence_rank(r.confidence),
            not r.address,
            -registers[place_key(r)],
        ),
    )


def too_common(finding: Finding) -> bool:
    """More than 100 other people have the same name and fit as well."""
    return (
        finding.confidence == Confidence.POSSIBLE
        and finding.payload.get("strangers", 0) > 100
    )


def _has_address(state: ScanState) -> bool:
    return bool(
        _addresses(state)
        or any(r.address and not too_common(r) for r in area_records(state))
    )


def _state_what_is_known(state: ScanState) -> WhatIsKnown:
    def described(b: Breach) -> str:
        year = b.breach_date[:4]
        name = b.title if not year or year in b.title else f"{b.title} ({year})"
        return ": ".join(filter(None, [name, lost_data(b)]))

    leaks: dict[str, int] = {}
    for c in state.findings_of(Credential):
        if c.password or c.password_hash:
            leaks[c.source_breach] = leaks.get(c.source_breach, 0) + 1
    google: list[str] = []
    for g in state.findings_of(GoogleFootprint):
        google += [f"Name: {g.account_name}"] if g.account_name else []
        google += [f"Profile picture: {g.photo_url}"] if g.photo_url else []
        if g.maps_entries:
            shown = f"{g.maps_entries} reviews and photos on Google Maps"
            google.append(f"{shown}: {g.maps_url}")
        google += [f"Name in Play Games: {g.games_name}"] if g.games_name else []
        google += ["Public calendar"] if g.public_calendar else []
        if g.services:
            google.append(f"Active services: {', '.join(g.services)}")
    return WhatIsKnown(
        handles_and_usernames=_handles(state),
        platforms_with_accounts=_active_accounts(state),
        recovery_hints=[
            f"{a.platform} shows {' and '.join(a.payload['recovery'])} to each person "
            f"who types {a.selector or 'your email'} in its form for a lost password"
            for a in state.findings_of(Account)
            if a.payload.get("recovery")
        ],
        physical_data=_addresses(state),
        credentials_exposed=[
            f"{breach or 'Unknown source'}: {counted(n, 'leaked password')}"
            for breach, n in leaks.items()
        ],
        google_footprint=google,
        breach_history=[described(b) for b in worst_breaches(state)],
    )


def score_parts(state: ScanState) -> list[tuple[str, int]]:
    """What the risk score is made of: (reason, points).

    A finding rated UNVERIFIED is not tied to this target, so it never moves
    the number. A profile that is only possible counts half.
    """
    every: list[Any] = state.findings
    findings = [f for f in every if f.confidence != Confidence.UNVERIFIED]

    def of(kind: type[Finding]) -> list[Any]:
        return [f for f in findings if isinstance(f, kind)]

    breaches = sum(map(is_real, of(Breach)))
    creds = of(Credential)
    plain = sum(c.password is not None for c in creds)
    hashed = sum(bool(c.password_hash) and c.password is None for c in creds)
    accounts = of(Account)
    possible = [a for a in accounts if a.confidence == Confidence.POSSIBLE]
    maybe = sum(not too_common(a) for a in possible)
    sure = len(accounts) - len(possible)
    # a footprint alone can never reach HIGH
    sure_points = min(sure * 2, 20)
    home = any(
        r.address and r.confidence == Confidence.CONFIRMED for r in area_records(state)
    )

    # the number that the user typed says nothing about what is public
    typed = {c.value for c in state.selectors if c.origin == "input"}
    phone = bool(state.generic_findings("phone_record")) or any(
        p.selector and p.selector not in typed for p in of(PhoneIntel)
    )
    lost = len(breaches_that_lost(state, "password"))
    lost_points = min(sum(password_storage(b)[0] for b in unseen_passwords(state)), 20)
    ids = len(breaches_that_lost(state, _ID_NUMBERS))

    parts = [
        (
            counted(breaches, "data breach", "data breaches"),
            min(breaches * 2, 30),
        ),
        (f"passwords lost in {counted(lost, 'breach', 'breaches')}", lost_points),
        (f"ID numbers lost in {counted(ids, 'breach', 'breaches')}", 15 * bool(ids)),
        (counted(plain, "readable leaked password"), min(plain * 5, 30)),
        (counted(hashed, "scrambled leaked password"), min(hashed, 10)),
        ("malware on your computer sent your data", 40 * bool(of(InfostealerLog))),
        (
            counted(len(of(BrokerExposure)), "people-search page"),
            min(len(of(BrokerExposure)) * 3, 15),
        ),
        ("your confirmed home address is public", 20 * home),
        (
            "an address with your name is public",
            10 * (_has_address(state) and not home),
        ),
        ("your phone number is public", 5 * phone),
        (counted(sure, "account of yours", "accounts of yours"), sure_points),
        (
            f"{counted(maybe, 'account')} that may be yours",
            min(maybe, 20 - sure_points),
        ),
        ("details of your Google account", 2 * bool(of(GoogleFootprint))),
    ]
    return [(reason, points) for reason, points in parts if points]


def _state_risk_floor(state: ScanState) -> int:
    """The risk score, from the scan findings only."""
    return min(sum(points for _, points in score_parts(state)), 100)


def _state_identity_summary(state: ScanState) -> str:
    """One paragraph of facts from the findings."""

    says = []
    if state.findings_of(InfostealerLog):
        says.append("Malware on a computer of yours copied the saved passwords.")

    if breaches := list(filter(is_real, state.findings_of(Breach))):
        passwords = breaches_that_lost(state, "password")
        plain = sum(password_storage(b)[1] == "in plain text" for b in passwords)
        lost = {
            f"passwords ({plain} in plain text)" if plain else "passwords": passwords,
            "ID numbers": breaches_that_lost(state, _ID_NUMBERS),
            "home addresses": breaches_that_lost(state, "physical address"),
            "phone numbers": breaches_that_lost(state, "phone number"),
        }
        facts = [f"{len(hit)} lost {what}" for what, hit in lost.items() if hit]
        known = counted(len(breaches), "known breach", "known breaches")
        says.append(
            f"Your data is in {known}" + (f": {', '.join(facts)}." if facts else ".")
        )

    creds = state.findings_of(Credential)
    clear = sum(c.password is not None for c in creds)
    hashed = sum(bool(c.password_hash) and c.password is None for c in creds)
    leaked = [f"{clear} in plain text"] * bool(clear) + [f"{hashed} scrambled"] * bool(
        hashed
    )
    if leaked:
        says.append(f"Leaked records show your passwords: {', '.join(leaked)}.")

    accounts = [a for a in state.findings_of(Account) if a.confidence != "unverified"]
    active = {a.platform for a in accounts if a.active}
    maybe = {a.platform for a in accounts} - active
    if active:
        says.append(f"You have accounts on {counted(len(active), 'site')}.")
    if maybe:
        sites = f"{len(maybe)} sites" if len(maybe) > 5 else ", ".join(sorted(maybe))
        says.append(f"Accounts on {sites} may be yours, but we cannot prove it.")

    if brokers := broker_pages(state):
        says.append(
            f"{counted(len(brokers), 'people-search page')} can show your details."
        )
    if listed := state.generic_findings("phone_record"):
        says.append(
            f"Public records show your phone number {counted(len(listed), 'time')}."
        )
    says += [
        f"The FCC has {f.title}." for f in state.generic_findings("phone_complaints")
    ]
    if records := area_records(state):
        says.append(
            f"Public records show {counted(len(records), 'entry', 'entries')} for a "
            "person with your name in your area. It can be you or another person with "
            "the same name."
        )
    every: list[Any] = state.findings
    sure = sum(f.confidence == Confidence.CONFIRMED for f in every)
    if not says and sure:
        return f"We found {counted(sure, 'result')} about you."
    if not says:
        return "We found nothing that is clearly about you."
    if not sure:
        says.insert(0, "We found nothing that is certainly about you.")
    return " ".join(says)
