"""Leaks from breaches: passwords, stolen logins and ID numbers."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from eidolon.analysis.facts import (
    _ID_NUMBERS,
    breaches_that_lost,
    is_real,
    newest_breaches,
    password_storage,
    unseen_passwords,
)
from eidolon.core.findings import (
    Breach,
    Confidence,
    Credential,
    InfostealerLog,
    Paste,
    Severity,
)
from eidolon.core.leaks import Leak, LeakFix
from eidolon.core.places import state_code
from eidolon.core.state import ScanState
from eidolon.pipeline.leaks.common import leak_id, make, seen, some

_FREEZE = [
    "https://www.equifax.com/personal/credit-report-services/credit-freeze/",
    "https://www.experian.com/freeze/center.html",
    "https://www.transunion.com/credit-freeze",
]

_IRS_PIN = (
    "https://www.irs.gov/identity-theft-fraud-scams/get-an-identity-protection-pin"
)


def stolen_logins(state: ScanState) -> Iterator[Leak]:
    for log in state.findings_of(InfostealerLog):
        name = log.computer_name or "with no name"
        yield make(
            leak_id("malware", log.dedup_key),
            f"Malware on the computer {name} copied the saved passwords and logins",
            LeakFix(
                skill="breach-response",
                title=f"Clean the computer {name}, then change each saved password",
                how="Do not type a new password on it. Use a clean device, start with "
                "the email and the bank, and sign out of all devices. Ask the phone "
                "company for a SIM PIN",
                inputs={"computer": name, "date": log.date_compromised[:10]},
                effort=0,
            ),
            [log],
            harm="A stranger can sign in to the accounts, also with two-step login, "
            "because this malware copies the open sessions too",
            severity=Severity.CRITICAL,
            proof=[seen(log, f"Hudson Rock: a log of {log.date_compromised[:10]}")],
        )
    if logs := state.generic_findings("stealer_username"):
        yield make(
            leak_id("malware", "username"),
            f"Malware copied the saved logins of {len(logs)} computers, and one login "
            "on each has the username. Another person can have the same username",
            LeakFix(
                skill="breach-response",
                title="Check if the person used one of these computers",
                how="If yes, clean it before you change a password",
                inputs={"computers": [f.title for f in logs]},
                effort=1,
            ),
            logs,
            harm="If yes, a stranger can sign in to the accounts",
            is_it_you=Confidence.UNVERIFIED,
            proof=[seen(f) for f in logs[:5]],
        )


def passwords(state: ScanState) -> Iterator[Leak]:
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
            text = f"The password from {site} is public in plain text"
            if hints := sorted({c.hint for c in leaked if c.hint}):
                text += f" ({'; '.join(hints)})"
            severity = Severity.CRITICAL
        elif leaked:
            text = f"The password from {site} is public in a scrambled form that "
            text += "criminals can often undo"
            severity = Severity.HIGH
        elif breaches[0].payload.get("collection"):
            text = (
                f"{site}, a collection of stolen logins from many sites, has the email"
            )
            how = "Start with the password of the email"
            severity = Severity.HIGH
        else:
            points, stored = password_storage(breaches[0])
            text = f"{site} lost the password" + f" ({stored})" * bool(stored)
            text += f" in {year}" * bool(year)
            severity = Severity.HIGH if points > 3 else severity
        yield make(
            leak_id("password", key),
            text,
            LeakFix(
                skill="breach-response",
                title=(
                    "Change each password that more than one site has"
                    if how
                    else f"Change the password for {site}, and on each site with the "
                    "same one"
                ),
                how=how,
                inputs={"site": site},
                effort=1,
            ),
            found,
            harm="A stranger can try this password on the other accounts",
            severity=severity,
            proof=[seen(f) for f in {type(f): f for f in found}.values()],
        )


def other_breaches(state: ScanState) -> Iterator[Leak]:
    ids = breaches_that_lost(state, _ID_NUMBERS)
    if ids:
        in_us = state_code(state.location_state or "")
        abroad = state.location_state and not in_us
        yield make(
            leak_id("id-numbers"),
            f"{some(b.title for b in ids)} lost ID numbers of their users",
            LeakFix(
                skill="breach-response",
                title="Freeze the credit",
                how=(
                    "Ask the credit agencies of the country"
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
            harm="A stranger can open credit in this name. An ID number stays the same "
            "for many years",
            severity=Severity.HIGH,
            proof=[seen(b) for b in ids[:5]],
        )
    known = {page for leak in passwords(state) for page in leak.pages}
    known |= {b.dedup_key for b in ids}
    rest: list[Any] = [b for b in newest_breaches(state) if is_real(b)]
    rest += state.findings_of(Credential) + state.findings_of(Paste)
    rest = [f for f in rest if f.dedup_key not in known]
    if rest:
        names = [getattr(f, "source_breach", "") or f.title for f in rest]
        yield make(
            leak_id("breaches"),
            f"{some(names)} leaked the email address and other data",
            LeakFix(
                skill="breach-response",
                title="Turn on the alerts for new breaches, and expect false emails",
                how="No change removes this data",
                inputs={"form": "https://haveibeenpwned.com/NotifyMe"},
                effort=1,
            ),
            rest,
            harm="A stranger who knows these sites can send a false message that "
            "looks real",
            severity=Severity.LOW,
            proof=[seen(f, url=getattr(f, "url", "")) for f in rest[:5]],
        )
