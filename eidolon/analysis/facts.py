"""Deterministic facts derived from scan findings: what-is-known, risk floor,
identity summary, top-risk filtering, account/breach/address markers.

No LLM involvement — these functions translate ``state.findings`` into the
human-readable facts the narrative step and the deterministic fallback both
consume. The LLM writes narrative only; this module writes the floor.
"""

from __future__ import annotations

from eidolon.analysis.normalize import _clean_addresses, _clean_handles, _stringify
from eidolon.core.findings import (
    Account,
    Breach,
    BrokerExposure,
    Confidence,
    Credential,
    GoogleFootprint,
    InfostealerLog,
    PersonRecord,
    PhoneIntel,
    confidence_rank,
)
from eidolon.core.state import ScanState

#: Breach names that appear verbatim in prompts' few-shot examples; treated as
#: hallucinations unless grounded in real findings.
_EXAMPLE_LEAK_TOKENS = ("parkmobile", "luminpdf", "lumin pdf", "pdl breach")


def _real_breach_names(state: ScanState) -> set[str]:
    """Return the set of real breach names from Breach findings."""
    names = set()
    for f in state.findings or []:
        if isinstance(f, Breach):
            if f.title:
                names.add(f.title.lower())
    for f in state.findings or []:
        if isinstance(f, Credential):
            if f.source_breach:
                names.add(f.source_breach.lower())
    return names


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
        return _has_address(state)
    if category == "broker":
        return any(isinstance(x, BrokerExposure) for x in f)
    return True  # unknown category: don't second-guess


#: claim tokens → the finding-category that must exist for the claim to be grounded
_CLAIM_CATEGORIES: tuple[tuple[tuple[str, ...], str], ...] = (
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
    return False


def _filter_top_risks(risks: list, state: ScanState) -> list[str]:
    """Filter and order the top risks, preferring real breaches + infostealers.
    Drops hallucinated example tokens (parkmobile, luminpdf, pdl breach) unless
    grounded in actual findings.
    """
    real_breaches = _real_breach_names(state)
    scored: list[tuple[int, str]] = []
    for r in risks or []:
        s = _stringify(r).strip()
        if not s:
            continue
        low = s.lower()
        leaked = any(tok in low for tok in _EXAMPLE_LEAK_TOKENS)
        grounded = any(name in low for name in real_breaches)
        if leaked and not grounded:
            continue  # drop hallucinated example breach name
        if not grounded and _claim_is_ungrounded(s, state):
            # drop a risk asserting a category the scan never found — unless it's
            # grounded in a real breach (whose data classes may name an address,
            # license plate, etc. that has no separate finding of its own)
            continue
        score = 0
        if any(b.lower() in low for b in real_breaches):
            score += 10
        if "infostealer" in low or "malware" in low:
            score += 15
        if "password" in low and "leak" in low:
            score += 8
        if "address" in low and ("home" in low or "street" in low):
            score += 7
        if "phone" in low and ("sim" in low or "swap" in low):
            score += 6
        scored.append((score, s))
    scored.sort(key=lambda x: x[0], reverse=True)
    return [r for _, r in scored[:5]]


def _active_accounts(state: ScanState) -> list[str]:
    """Platforms with an account that is confirmed or shows the target."""
    return [
        f.platform
        for f in state.findings_of(Account)
        if f.platform
        and (f.active or confidence_rank(f.confidence) >= confidence_rank("probable"))
    ]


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
    single = [
        b.records[0] for b in state.findings_of(BrokerExposure) if len(b.records) == 1
    ]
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


def area_records(state: ScanState) -> list[PersonRecord]:
    """Register entries with the target's name in the target's area."""
    records = state.findings_of(PersonRecord)
    known = [r for r in records if r.confidence != Confidence.UNVERIFIED]
    return sorted(known, key=lambda r: -confidence_rank(r.confidence))


def _has_address(state: ScanState) -> bool:
    return bool(_addresses(state) or any(r.address for r in area_records(state)))


def _state_what_is_known(state: ScanState) -> dict[str, list[str]]:
    """The WhatIsKnown lists, from the findings."""

    def dated(b: Breach) -> str:
        return f"{b.title} ({b.breach_date.year})" if b.breach_date else b.title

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
            f"{breach or 'Unknown source'}: {n} password record(s)"
            for breach, n in leaks.items()
        ],
        "google_footprint": google,
        "breach_history": [dated(b) for b in state.findings_of(Breach)],
    }


def _state_risk_floor(state: ScanState) -> int:
    """A minimum risk score derived from scan findings, so a failed LLM
    analysis never reports 0/low for a heavily-exposed target."""
    score = 0
    # Identity gate: a finding rated UNVERIFIED is not tied to this target (a
    # bare username claim, a name-only court record - same name is not the same
    # person), so it never moves the number. It still appears in the report as
    # informational footprint. Everything POSSIBLE and above scores.
    findings = [
        f
        for f in (state.findings or [])
        if confidence_rank(getattr(f, "confidence", Confidence.POSSIBLE))
        > confidence_rank(Confidence.UNVERIFIED)
    ]

    # Breaches: +2 each, max 30
    breaches = [f for f in findings if isinstance(f, Breach)]
    score += min(len(breaches) * 2, 30)

    # Credentials: plaintext +5 each (max 30), hashed +1 each (max 10)
    creds = [f for f in findings if isinstance(f, Credential)]
    plain = [c for c in creds if c.password is not None]
    hashed = [c for c in creds if c.password_hash and c.password is None]
    score += min(len(plain) * 5, 30)
    score += min(len(hashed), 10)

    # Infostealer: +40
    if any(isinstance(f, InfostealerLog) for f in findings):
        score += 40

    # Broker exposures: +3 each, max 15
    brokers = [f for f in findings if isinstance(f, BrokerExposure)]
    score += min(len(brokers) * 3, 15)

    # Address: +10
    if _has_address(state):
        score += 10

    # Phone: +5
    if any(isinstance(f, PhoneIntel) for f in findings):
        score += 5

    # Accounts tied to this target (UNVERIFIED username claims already filtered
    # out above): real identity-correlation exposure. +2 each, capped so a
    # footprint alone can never reach HIGH - breach/credential/infostealer are
    # the severe categories.
    accounts = [f for f in findings if isinstance(f, Account)]
    score += min(len(accounts) * 2, 20)

    if any(isinstance(f, GoogleFootprint) for f in findings):
        score += 2

    return min(score, 100)


def _state_identity_summary(state: ScanState) -> str:
    """Factual one-paragraph summary from scan findings — used when the LLM's
    narrative is unavailable, so the report is never blank."""
    parts = []
    findings = state.findings or []

    # Breaches - count all
    breaches = [f for f in findings if isinstance(f, Breach)]
    if breaches:
        parts.append(f"your email appears in {len(breaches)} known data breach(es)")

    # Credentials - plaintext vs hashed
    creds = [f for f in findings if isinstance(f, Credential)]
    plain = [c for c in creds if c.password is not None]
    hashed = [c for c in creds if c.password_hash and c.password is None]
    bits = []
    if plain:
        bits.append(f"{len(plain)} in plaintext")
    if hashed:
        bits.append(f"{len(hashed)} hashed")
    if bits:
        parts.append(f"breach dumps expose {' and '.join(bits)} password(s)")

    # Infostealer
    if any(isinstance(f, InfostealerLog) for f in findings):
        parts.append("infostealer malware logs hold your full saved-credential store")

    # Active accounts
    accounts = [
        f for f in findings if isinstance(f, Account) and f.confidence != "unverified"
    ]
    active = {f.platform for f in accounts if f.active}
    maybe = {f.platform for f in accounts} - active
    if active:
        parts.append(f"active accounts were found on {len(active)} platform(s)")
    if maybe:
        parts.append(
            f"profiles on {', '.join(sorted(maybe))} use the same username, "
            "but they can belong to someone else"
        )

    records = area_records(state)
    if records:
        parts.append(
            f"public registers show {len(records)} address(es) for a person with "
            "your name in your area"
        )

    if not parts:
        return "No significant exposure detected."

    return "Automated summary, without AI text: " + "; ".join(parts) + "."
