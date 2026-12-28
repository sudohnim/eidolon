"""Public registers that hold phone numbers: licenses, and complaints about calls.

``data/registers.json`` has the columns of each register and who holds it. No key
is necessary.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from contextvars import copy_context
from dataclasses import dataclass

import httpx
import structlog
from pydantic import BaseModel

from eidolon.core.findings import Confidence, Finding, Severity
from eidolon.sources._http import client
from eidolon.sources.base import NotSearched, Tool
from eidolon.sources.inputs import PhoneInput
from eidolon.utils import counted, daemon_future, load_data

PAGE = 100
COMPLAINTS = "https://opendata.fcc.gov/resource/3xyp-aqkj.json"
COMPLAINTS_LABEL = "FCC complaints about unwanted calls"


@dataclass(frozen=True)
class PhoneRegister:
    label: str
    url: str
    phone: str
    #: the columns with the name of a person
    person: Sequence[str] = ()
    business: str = ""
    #: the street columns, then the city, the state and the zip code
    place: Sequence[str] = ()
    date: str = ""
    #: the phone column holds a number and not a text
    numeric: bool = False


REGISTERS = [
    PhoneRegister(entry["label"], entry["url"], **entry["by_phone"])
    for entry in load_data("registers.json")["registers"]
    if "by_phone" in entry
]


_COMPANY = re.compile(
    r"\b(l\.?l\.?c|inc|corp|co|ltd|l\.?l?\.?p|pllc|pc|company|group|services?|trust|"
    r"partners|associates|enterprises|holdings|restaurant|church|center|school|"
    r"day ?care|child ?care|construction|management|city|state|university)\b",
    re.I,
)


class PhoneEntry(BaseModel):
    register_name: str
    person: str = ""
    business: str = ""
    address: str = ""
    year: str = ""
    url: str = ""


class PhoneRegistersOutput(BaseModel):
    phone: str = ""
    entries: list[PhoneEntry] = []
    complaints: int = 0
    last_complaint: str = ""


def _human(name: str) -> str:
    """The name as "First Last", or nothing for the name of a company."""
    if _COMPANY.search(name) or re.search(r"\d|&", name):
        return ""
    last, comma, first = name.partition(",")
    words = (f"{first} {last}" if comma else name).split()
    return " ".join(words).title() if 2 <= len(words) <= 4 else ""


def _formats(phone: str) -> str:
    """The forms of a US number in the registers, as a list for the query."""
    area, office, line = phone[-10:-7], phone[-7:-4], phone[-4:]
    forms = (
        f"{area}{office}{line}",
        f"{area}-{office}-{line}",
        f"({area}) {office}-{line}",
        f"({area}){office}-{line}",
    )
    return ",".join(f"'{form}'" for form in forms)


def _get(url: str, params: dict[str, str | int]) -> list[dict]:
    # a query on a cold dataset takes up to 30 seconds
    with client(timeout=httpx.Timeout(10.0, read=45.0)) as http:
        resp = http.get(url, params=params)
    resp.raise_for_status()
    return resp.json()


def _read(reg: PhoneRegister, phone: str) -> list[PhoneEntry]:
    forms = phone[-10:] if reg.numeric else _formats(phone)
    where = f"{reg.phone} in({forms})"
    params: dict[str, str | int] = {"$where": where, "$limit": PAGE}
    entries: dict[tuple[str, str, str], PhoneEntry] = {}
    for row in _get(reg.url, params):
        text = {k: re.sub(r"\s+", " ", str(v)).strip() for k, v in row.items()}
        *street, city, state, zip_code = [
            *("" for _ in range(3 - len(reg.place))),
            *(text.get(c, "") for c in reg.place),
        ]
        parts = (" ".join(filter(None, street)), city, f"{state} {zip_code[:5]}")
        dated = re.search(r"(19|20)\d\d", text.get(reg.date, ""))
        entry = PhoneEntry(
            register_name=reg.label,
            person=" ".join(text[c] for c in reg.person if text.get(c)),
            business=text.get(reg.business, ""),
            address=", ".join(p.strip() for p in parts if p.strip()),
            year=dated[0] if dated else "",
            url=str(httpx.URL(reg.url, params=params)),
        )
        key = (entry.person.lower(), entry.business.lower(), entry.address.lower())
        if key not in entries or entry.year > entries[key].year:
            entries[key] = entry
    return list(entries.values())


def _complaints(phone: str) -> tuple[int, str]:
    forms = _formats(phone)
    select = "count(*) as total,max(issue_date) as last"
    # the caller often gives a number that is not theirs
    where = f"caller_id_number in({forms})"
    row = _get(COMPLAINTS, {"$select": select, "$where": where})[0]
    return int(row["total"]), str(row.get("last") or "")[:4]


class PhoneRegisters(Tool[PhoneInput, PhoneRegistersOutput]):
    name = "phone_registers"
    output_schema = PhoneRegistersOutput
    timeout_s = 45
    #: one open-data host per state or city
    vendor = ""

    def to_findings(self, out: PhoneRegistersOutput) -> list[Finding]:
        findings = [
            Finding(
                kind="phone_record",
                dedup_key=(
                    f"phone_record:{e.register_name}:{e.person}:{e.business}:"
                    f"{e.address}"
                ).lower(),
                title=e.person or e.business,
                severity=Severity.MEDIUM,
                # a number goes to another person after some years
                confidence=Confidence.POSSIBLE,
                payload=e.model_dump(),
            )
            for e in out.entries
        ]
        # the number of an office has many names, and none is the target for sure
        names = {name for e in out.entries if (name := _human(e.person))}
        findings += [
            Finding(
                kind="footprint_element",
                dedup_key=f"phone_name:{name}".lower(),
                title=name,
                severity=Severity.INFO,
                confidence=Confidence.POSSIBLE,
                payload={"element_type": "HUMAN_NAME", "value": name},
            )
            for name in names
            if len(names) == 1
        ]
        if n := out.complaints:
            findings.append(
                Finding(
                    kind="phone_complaints",
                    dedup_key=f"phone_complaints:{out.phone}",
                    title=f"{counted(n, 'complaint')} about calls from {out.phone}",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    payload={"count": n, "last": out.last_complaint},
                )
            )
        return findings

    def check(self, inp: PhoneInput) -> None:
        if not inp.phone.startswith("+1"):
            raise NotSearched("the registers hold US numbers only")

    def run_summary(self, out: PhoneRegistersOutput) -> str:
        return (
            f"{len(out.entries)} entries, {out.complaints} complaints about calls "
            "from this number"
        )

    def _run(
        self, inp: PhoneInput, log: structlog.stdlib.BoundLogger
    ) -> PhoneRegistersOutput:
        phone = inp.phone
        futures = [
            (r.label, daemon_future(copy_context().run, _read, r, phone))
            for r in REGISTERS
        ]
        calls = daemon_future(copy_context().run, _complaints, phone)
        self._settle([calls, *(f for _, f in futures)])
        out, failed = PhoneRegistersOutput(phone=phone), []
        for label, future in futures:
            try:
                out.entries += future.result(timeout=0)
            except Exception as e:
                log.warning("register failed", register=label, error=type(e).__name__)
                failed.append(label)
        try:
            out.complaints, out.last_complaint = calls.result(timeout=0)
        except Exception as e:
            log.warning("complaints failed", error=type(e).__name__)
            failed.append(COMPLAINTS_LABEL)
        if len(failed) > len(REGISTERS):
            raise RuntimeError("no register answered")
        if failed:
            self.incomplete = "no answer from " + ", ".join(failed)
        log.info("ok", entries=len(out.entries))
        return out
