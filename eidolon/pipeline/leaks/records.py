"""Leaks from the public registers, a phone number and PGP keys."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from eidolon.analysis.facts import plain_case
from eidolon.analysis.sites import register
from eidolon.core.findings import (
    Confidence,
    CorporateRecord,
    CourtRecord,
    Finding,
    PersonRecord,
    Severity,
)
from eidolon.core.leaks import Leak, LeakFix
from eidolon.core.request import decision_key
from eidolon.core.state import ScanState
from eidolon.pipeline.decisions import decision_value
from eidolon.pipeline.leaks.common import ask, leak_id, make, page_id, seen, some

#: the owner can change the address or the entry in these registers
_CAN_CHANGE = {"property": 60, "license": 30, "company": 30}


def records(state: ScanState) -> Iterator[Leak]:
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
            f"{texts[0].rstrip('.')}. It can be about another person",
            severity=found[0].severity,
            proof=[seen(f, t, _url(f)) for f, t in zip(found, texts)][:5],
        )
    if unsure:
        yield ask(
            "records",
            unsure,
            f"{len(unsure)} public records have the name, but nothing else matches",
            severity=Severity.INFO,
            proof=[seen(f, _record_text(f), _url(f)) for f in unsure[:5]],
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
        return f"A company register shows the name{role} at {f.company_name}"
    where = f.payload.get("address")
    return f"{f.payload.get('register_name')} shows the phone number with " + ", ".join(
        filter(None, [f.title, where])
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
        harm=(
            "Anybody can see where the person lives"
            if getattr(f, "address", "")
            else "Anybody can read it, and the people-search sites copy it"
        ),
        is_it_you=f.confidence,
        severity=Severity.HIGH if getattr(f, "address", "") else Severity.LOW,
        proof=[seen(f, _record_text(f), _url(f))],
    )


def phone_and_keys(state: ScanState) -> Iterator[Leak]:
    for f in state.generic_findings("phone_complaints"):
        yield make(
            page_id(f.dedup_key),
            f"People complain about calls that show {f.selector or 'the number'}",
            LeakFix(
                skill="public-record",
                title="If the person did not make the calls, tell the phone company",
                how="Somebody shows this number in place of their own. The FCC takes "
                "a complaint too",
                inputs={"form": "https://consumercomplaints.fcc.gov"},
                effort=1,
            ),
            [f],
            harm="People can block the number, or blame the person for these calls",
            proof=[seen(f, f.title, "https://consumercomplaints.fcc.gov")],
        )
    keys = [
        f
        for f in state.generic_findings("footprint_element")
        if f.provenance.source == "pgp"
    ]
    if keys:
        yield make(
            leak_id("pgp"),
            f"A server for PGP keys shows {some(f.title for f in keys)} next to the "
            "email",
            LeakFix(
                skill="public-record",
                title="Make the next PGP key without the name",
                how="This server keeps each key. The server keys.openpgp.org shows "
                "an address only after an OK by email",
                inputs={"page": "https://keyserver.ubuntu.com"},
                effort=4,
            ),
            keys,
            harm="A stranger who has the email can learn the name and the other "
            "addresses",
            is_it_you=Confidence.POSSIBLE,
            severity=Severity.LOW,
            proof=[seen(f) for f in keys[:5]],
        )
