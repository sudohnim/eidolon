"""What the findings say about the target: what leaked."""

from __future__ import annotations

import re

from eidolon.core.findings import Account, Breach, Confidence, Credential
from eidolon.core.state import ScanState

#: numbers that open credit; a partial number does not
_ID_NUMBERS = r"^(?!partial).*(social security|government|passport|driver|tax id)"


#: how a site stored its passwords -> (how bad it is, words for the report)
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


def newest_breaches(state: ScanState) -> list[Breach]:
    return sorted(state.findings_of(Breach), key=lambda b: b.breach_date, reverse=True)


def confirmed_usernames(state: ScanState) -> list[str]:
    """Usernames on profiles that are proven to belong to the target."""
    return [
        a.payload["profile"]["username"]
        for a in state.findings_of(Account)
        if a.confidence == Confidence.CONFIRMED
        and (a.payload.get("profile") or {}).get("username")
    ]


def plain_case(text: str) -> str:
    """12-34 31ST AVE, ASTORIA, NY -> 12-34 31st Ave, Astoria, NY"""
    text = re.sub(r"\b(?!LLC|USA|INC)[A-Z]{3,}\b", lambda m: m[0].capitalize(), text)
    text = re.sub(r"\b\d+(ST|ND|RD|TH)\b", lambda m: m[0].lower(), text)
    return re.sub(r"\b(ST|RD|DR|LN|PL)\b", lambda m: m[0].capitalize(), text)
