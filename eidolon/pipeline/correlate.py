"""Pivots: the other identifiers of the target that the scan finds."""

import ipaddress
import re
from collections import Counter

from eidolon.analysis.facts import confirmed_usernames
from eidolon.analysis.normalize import _clean_handles
from eidolon.core.findings import Account, Confidence, Credential
from eidolon.core.state import InputClassification, ScanState, Selector

MAX_PIVOTS = 5
MAX_PIVOTS_PER_KIND = 3
_LEAD = "leaked record or profile"


def _covered(state: ScanState) -> set[tuple[str, str]]:
    """The (type, value) pairs the scan already searched on."""
    return {(c.type, c.value.lower()) for c in state.classifications} | {
        (s.kind, s.value.lower()) for s in state.selectors
    }


def _mailbox(email: str) -> str:
    """The mailbox behind an address: no +tag, and no dots for Gmail."""
    local, _, domain = email.lower().partition("@")
    local = local.split("+")[0]
    if domain in ("gmail.com", "googlemail.com"):
        local = local.replace(".", "")
    return f"{local}@{domain}"


def new_pivots(state: ScanState, searched: set[str]) -> list[InputClassification]:
    """Aliases, usernames and phones in the leaked records and the confirmed
    profiles of the target that no search used before."""
    mailboxes = {_mailbox(c.value) for c in state.classifications if c.type == "email"}
    found: dict[str, list[str]] = {"email": [], "username": [], "phone": []}
    for c in state.findings_of(Credential):
        if _mailbox(c.email) in mailboxes:
            found["email"].append(c.email)
            found["username"] += _clean_handles([c.username])
            found["phone"].append(c.phone)
    found["username"] += _clean_handles(confirmed_usernames(state))
    found["email"] += [
        f.title
        for f in state.generic_findings("footprint_element")
        if f.payload.get("element_type") == "EMAILADDR"
        and f.confidence == Confidence.CONFIRMED
    ]
    for account in state.findings_of(Account):
        if account.confidence == Confidence.CONFIRMED:
            for key, value in (account.payload.get("profile") or {}).items():
                if re.fullmatch(r"[^@\s]+@[^@\s]+\.\w+", str(value)):
                    if "noreply" not in value:
                        found["email"].append(value)
                elif re.search(r"github|twitter|instagram", key):
                    handle = str(value).rstrip("/").rpartition("/")[2].lstrip("@")
                    found["username"] += _clean_handles([handle])
    seen = _covered(state)
    used = Counter(sel.kind for sel in state.selectors if sel.derivation == _LEAD)
    pivots: list[InputClassification] = []
    for kind, values in found.items():
        fresh = []
        for value in values:
            key = (kind, value.lower())
            if (
                key not in seen
                and value.lower() not in searched
                and _valid_pivot_value(kind, value)
            ):
                seen.add(key)
                fresh.append(
                    InputClassification.model_validate(
                        {"type": kind, "value": value, "raw": value}
                    )
                )
        pivots += fresh[: MAX_PIVOTS_PER_KIND - used[kind]]
    return pivots[: MAX_PIVOTS - used.total()]


def pivot_selector(pivot: InputClassification) -> Selector:
    return Selector(
        kind=pivot.type,
        value=pivot.value,
        origin="derived",
        derivation=_LEAD,
        confidence=Confidence.PROBABLE,
    )


def _valid_pivot_value(ptype: str, pvalue: str) -> bool:
    """Validate a pivot value by type.

    HARDEN.2 — a pivot must be a *real* attackable value, not private
    infrastructure or a placeholder phone.
    """
    if not pvalue:
        return False
    if ptype == "ip":
        try:
            ip = ipaddress.ip_address(pvalue)
        except ValueError:
            return False
        # only globally routable addresses are worth pivoting on; RFC1918,
        # loopback, link-local, multicast, documentation + unspecified all slip
        # through ipaddress's validity check but are noise or the wrong target
        return bool(ip.is_global)
    if ptype == "email":
        return "@" in pvalue and "." in pvalue.split("@")[-1]
    if ptype in ("username", "name"):
        return len(pvalue) >= 3
    if ptype == "phone":
        # Require at least 7 digits (like the normalize_phone function)
        digits = re.sub(r"\D", "", pvalue)
        if len(digits) < 7:
            return False
        if len(set(digits)) == 1:
            return False  # 0000000, 1111111 — placeholder
        # sequential runs like 0123456 / 9876543 — placeholder
        fwd = "01234567890123456789"
        rev = "98765432109876543210"
        if digits in fwd or digits in rev:
            return False
        return True
    return False
