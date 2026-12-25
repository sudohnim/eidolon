"""Deterministic facts derived from scan findings: what-is-known, risk floor,
identity summary, top risks, account/breach/address markers.

No LLM involvement — these functions translate ``state.findings`` into the
human-readable facts the narrative step and the deterministic fallback both
consume. The LLM writes narrative only; this module writes the floor.
"""

from __future__ import annotations

import re
from collections import Counter
from datetime import date, datetime, timezone
from typing import Any

from eidolon.analysis.normalize import _clean_addresses, _clean_handles, _stringify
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
from eidolon.core.state import ScanState


def _has_category(state: ScanState, category: str) -> bool:
    """Whether the scan actually produced findings of a claim-category. Used to
    reject narrative that asserts a category the scan never found (an 8B model
    parrots prompt examples / hallucinates breaches when breach tools return
    nothing — see the dogfood finding)."""
    f = state.findings or []
    if category == "breach":
        return any(isinstance(x, (Breach, Credential)) for x in f)
    if category == "infostealer":
        return any(isinstance(x, InfostealerLog) for x in f)
    if category == "address":
        return _has_address(state) or any(
            "physical address" in data.lower()
            for b in state.findings_of(Breach)
            for data in b.data_classes
        )
    if category == "google":
        return any(isinstance(x, GoogleFootprint) for x in f)
    if category == "account":
        return any(isinstance(x, Account) for x in f)
    if category == "broker":
        return any(isinstance(x, BrokerExposure) for x in f)
    return True  # unknown category: don't second-guess


#: claim tokens → the finding-category that must exist for the claim to be grounded
_CLAIM_CATEGORIES: tuple[tuple[tuple[str, ...], str], ...] = (
    (("google maps", "google account"), "google"),
    (("username", "platforms"), "account"),
    (
        (
            "breach",
            "leak",
            "leaked",
            "hacked",
            "data dump",
            "password",
            "credential",
            "hashed",
            "plaintext",
        ),
        "breach",
    ),
    (
        ("infostealer", "info-stealer", "malware", "stealer log", "redline", "vidar"),
        "infostealer",
    ),
    (
        (
            "home address",
            "street address",
            "license plate",
            "where you live",
            "front door",
            "physical address",
        ),
        "address",
    ),
    (("data broker", "people-finder", "people finder", "broker site"), "broker"),
)


def _claim_is_ungrounded(text: str, state: ScanState) -> bool:
    """True if the text asserts a finding-category the scan has zero findings for."""
    low = _stringify(text).lower()
    for tokens, category in _CLAIM_CATEGORIES:
        if any(t in low for t in tokens) and not _has_category(state, category):
            return True
    # a scan knows what it found, not what exists
    if re.search(r"\blittle [\w ]*\b(available|known|public|exists?)\b", low):
        return True
    return _blames_an_account(low, state) or _claims_a_guess(low, state)


def _blames_an_account(low: str, state: ScanState) -> bool:
    """True if one sentence calls a site breached that only has an account."""
    leaked = " ".join(
        [b.title for b in state.findings_of(Breach)]
        + [c.source_breach for c in state.findings_of(Credential)]
    ).lower()
    sites = [a.platform.lower() for a in state.findings_of(Account) if a.platform]
    return any(
        re.search(rf"\b{re.escape(site)}\b", sentence)
        for sentence in re.split(r"(?<=[.!?])\s", low)
        if re.search(
            r"breach|leak|hacked|compromised|stolen|exposed|password", sentence
        )
        for site in sites
        if site not in leaked
    )


def _claims_a_guess(low: str, state: ScanState) -> bool:
    """True if one sentence says "your" about a profile that is only possible."""
    accounts = [a for a in state.findings_of(Account) if a.platform]
    known = {a.platform.lower() for a in accounts if a.confidence == "confirmed"}
    guesses = {a.platform.lower() for a in accounts} - known
    return any(
        re.search(rf"\b{re.escape(site)}\b", sentence)
        for sentence in re.split(r"(?<=[.!?])\s", low)
        if re.search(r"\byours?\b", sentence)
        and not re.search(
            r"\b(may|might|could|can|possibl[ey]|potentially)\b", sentence
        )
        for site in guesses
    )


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


def breaches_that_lost(state: ScanState, what: str) -> list[Breach]:
    """Breaches with this kind of data, newest first. For passwords the worst
    storage comes first, without the ones whose password this scan has itself."""
    seen = {
        c.source_breach.lower()
        for c in state.findings_of(Credential)
        if c.password or c.password_hash
    }
    lost = [
        b
        for b in newest_breaches(state)
        if any(re.search(what, d, re.I) for d in b.data_classes)
    ]
    if what != "password":
        return lost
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
            f"Someone could sign in to your accounts: malware on {len(logs)} "
            "computer(s) copied the saved passwords and logins."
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
    lost = breaches_that_lost(state, "password")
    passwords = [b.title for b in lost]
    if passwords:
        plain = sum(password_storage(b)[1] == "in plain text" for b in lost)
        risks.append(
            f"Someone could try your password from {listed(passwords)} on your other "
            "accounts. These sites lost the passwords of their users"
            + (f", {plain} of them in plain text." if plain else ".")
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
    leaks = [b for b in state.findings_of(Breach) if not b.is_spam_list]
    if names := {b.title for b in leaks} - clear - hashed - {*passwords, *ids}:
        risks.append(
            f"Someone could write a convincing fake email with your data from the "
            f"{listed(names)} breach(es)."
        )
    return risks[:5]


def _active_accounts(state: ScanState) -> list[str]:
    """Platforms with an account that is confirmed or shows the target."""
    return [
        f.platform
        for f in state.findings_of(Account)
        if f.platform
        and (f.active or confidence_rank(f.confidence) >= confidence_rank("probable"))
    ]


def newest_breaches(state: ScanState) -> list[Breach]:
    return sorted(
        state.findings_of(Breach), key=lambda b: b.breach_date or date.min, reverse=True
    )


#: data that harms a person most, in this order
_WORST_DATA = ("password", _ID_NUMBERS, "physical address", "phone number", "birth")


def _harm(breach: Breach) -> int:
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
    return ", ".join(words[:4] if more else words) + more


def _password_breaches(state: ScanState) -> list[str]:
    """Breaches that exposed passwords (hashed or plaintext)."""
    out = []
    for f in state.findings or []:
        if isinstance(f, Breach):
            data = f.data_classes
            if any("password" in d.lower() for d in data):
                out.append(f.title or f.payload.get("breach_name", "?"))
    return out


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


def _state_what_is_known(state: ScanState) -> dict[str, list[str]]:
    """The WhatIsKnown lists, from the findings."""

    def described(b: Breach) -> str:
        year = str(b.breach_date.year) if b.breach_date else ""
        name = b.title if not year or year in b.title else f"{b.title} ({year})"
        return ": ".join(filter(None, [name, lost_data(b)]))

    leaks: dict[str, int] = {}
    for c in state.findings_of(Credential):
        if c.password or c.password_hash:
            leaks[c.source_breach] = leaks.get(c.source_breach, 0) + 1
    google: list[str] = []
    for g in state.findings_of(GoogleFootprint):
        google += [f"Name: {g.account_name}"] if g.account_name else []
        google += g.services
        if g.maps_reviews_count:
            google.append(f"{g.maps_reviews_count} Maps reviews")
        google += [g.youtube_channel] if g.youtube_channel else []
    return {
        "handles_and_usernames": _handles(state),
        "platforms_with_accounts": _active_accounts(state),
        "physical_data": _addresses(state),
        "credentials_exposed": [
            f"{breach or 'Unknown source'}: {n} leaked password(s)"
            for breach, n in leaks.items()
        ],
        "google_footprint": google,
        "breach_history": [described(b) for b in worst_breaches(state)],
    }


def _count(n: int, thing: str, plural: str = "") -> str:
    return f"{n} {thing if n == 1 else plural or thing + 's'}"


def score_parts(state: ScanState) -> list[tuple[str, int]]:
    """What the risk score is made of: (reason, points).

    A finding rated UNVERIFIED is not tied to this target, so it never moves
    the number. A profile that is only possible counts half.
    """
    every: list[Any] = state.findings
    findings = [f for f in every if f.confidence != Confidence.UNVERIFIED]

    def of(kind: type[Finding]) -> list[Any]:
        return [f for f in findings if isinstance(f, kind)]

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

    lost = breaches_that_lost(state, "password")
    lost_points = min(sum(password_storage(b)[0] for b in lost), 20)
    ids = len(breaches_that_lost(state, _ID_NUMBERS))

    parts = [
        (
            _count(len(of(Breach)), "data breach", "data breaches"),
            min(len(of(Breach)) * 2, 30),
        ),
        (f"passwords lost in {_count(len(lost), 'breach', 'breaches')}", lost_points),
        (f"ID numbers lost in {_count(ids, 'breach', 'breaches')}", 15 * bool(ids)),
        (_count(plain, "readable leaked password"), min(plain * 5, 30)),
        (_count(hashed, "scrambled leaked password"), min(hashed, 10)),
        ("malware on your computer sent your data", 40 * bool(of(InfostealerLog))),
        (
            _count(len(of(BrokerExposure)), "people-search page"),
            min(len(of(BrokerExposure)) * 3, 15),
        ),
        ("your confirmed home address is public", 20 * home),
        (
            "an address with your name is public",
            10 * (_has_address(state) and not home),
        ),
        ("details of your phone number", 5 * bool(of(PhoneIntel))),
        (_count(sure, "account of yours", "accounts of yours"), sure_points),
        (f"{_count(maybe, 'account')} that may be yours", min(maybe, 20 - sure_points)),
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

    if breaches := state.findings_of(Breach):
        passwords = breaches_that_lost(state, "password")
        plain = sum(password_storage(b)[1] == "in plain text" for b in passwords)
        lost = {
            f"passwords ({plain} in plain text)" if plain else "passwords": passwords,
            "ID numbers": breaches_that_lost(state, _ID_NUMBERS),
            "home addresses": breaches_that_lost(state, "physical address"),
            "phone numbers": breaches_that_lost(state, "phone number"),
        }
        facts = [f"{len(hit)} lost {what}" for what, hit in lost.items() if hit]
        says.append(
            f"Your data is in {_count(len(breaches), 'known breach', 'known breaches')}"
            + (f": {', '.join(facts)}." if facts else ".")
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
        says.append(f"You have accounts on {_count(len(active), 'site')}.")
    if maybe:
        sites = f"{len(maybe)} sites" if len(maybe) > 5 else ", ".join(sorted(maybe))
        says.append(f"Accounts on {sites} may be yours, but we cannot prove it.")

    if brokers := broker_pages(state):
        says.append(
            f"{_count(len(brokers), 'people-search page')} can show your details."
        )
    if listed := state.generic_findings("phone_record"):
        says.append(
            f"Public records show your phone number {_count(len(listed), 'time')}."
        )
    says += [
        f"The FCC has {f.title}." for f in state.generic_findings("phone_complaints")
    ]
    if records := area_records(state):
        says.append(
            f"Public records show {_count(len(records), 'entry', 'entries')} for a "
            "person with your name in your area. It can be you or another person with "
            "the same name."
        )
    if not says:
        return "We found nothing that is clearly about you."
    every: list[Any] = state.findings
    if not any(f.confidence == Confidence.CONFIRMED for f in every):
        says.insert(0, "We found nothing that is certainly about you.")
    return " ".join(says)
