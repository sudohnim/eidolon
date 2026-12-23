"""Open registers of states and cities: donors, owners and license holders.

Each entry in REGISTERS is one public Socrata dataset. No key is necessary.
"""

from __future__ import annotations

from contextvars import copy_context
from dataclasses import dataclass

import httpx
import structlog
from pydantic import BaseModel

from eidolon.core.findings import Confidence, Finding, PersonRecord, Severity
from eidolon.sources._http import client
from eidolon.sources.base import Tool
from eidolon.sources.broker_scan import state_to_abbrev
from eidolon.sources.ny_corporations import _words
from eidolon.sources.places import in_area
from eidolon.utils import daemon_future, fold

PAGE = 200


@dataclass(frozen=True)
class Register:
    label: str
    url: str
    #: one column with the full name, or the first and the last name
    names: tuple[str, ...]
    #: the street columns, then the city, the state and the zip code
    place: tuple[str, ...]
    date: str
    #: the job, then the employer
    job: tuple[str, ...] = ()
    #: the job of each person in a register of one profession
    role: str = ""
    last_first: bool = True


_NY = "https://data.ny.gov/resource/"
_NYC = "https://data.cityofnewyork.us/resource/"
_WA = "https://data.wa.gov/resource/"

REGISTERS: dict[str, list[Register]] = {
    "ny": [
        Register(
            "New York State campaign donations",
            _NY + "e9ss-239a.json",
            ("flng_ent_first_name", "flng_ent_last_name"),
            ("flng_ent_add1", "flng_ent_city", "flng_ent_state", "flng_ent_zip"),
            "sched_date",
            ("emp_occupation", "employer"),
        ),
        Register(
            "New York City campaign donations",
            _NYC + "rjkp-yttg.json",
            ("name",),
            ("strno", "strname", "city", "state", "zip"),
            "date",
            ("occupation", "empname"),
        ),
        Register(
            "New York City property deeds and mortgages",
            _NYC + "636b-3b5g.json",
            ("name",),
            ("address_1", "address_2", "city", "state", "zip"),
            "good_through_date",
        ),
        Register(
            "New York property tax rolls",
            _NY + "7vem-aaz7.json",
            ("primary_owner_first_name", "primary_owner_last_name"),
            (
                "mailing_address_number",
                "mailing_address_street",
                "mailing_address_suff",
                "mailing_address_city",
                "mailing_address_state",
                "mailing_address_zip",
            ),
            "roll_year",
            role="Property owner",
        ),
        Register(
            "New York notaries",
            _NY + "rwbv-mz6z.json",
            ("commission_holder_name",),
            (
                "business_address_1_if_available",
                "business_city_if_available",
                "business_state_if_available",
                "business_zip_if_available",
            ),
            "term_issue_date",
            role="Notary",
            last_first=False,
        ),
        Register(
            "New York real estate licenses",
            _NY + "yg7h-zjbf.json",
            ("license_holder_name",),
            (
                "business_address_1",
                "business_city",
                "business_state",
                "business_zip",
            ),
            "license_expiration_date",
            ("license_type", "business_name"),
        ),
    ],
    "wa": [
        Register(
            "Washington State campaign donations",
            _WA + "kv7h-kjye.json",
            ("contributor_name",),
            (
                "contributor_address",
                "contributor_city",
                "contributor_state",
                "contributor_zip",
            ),
            "receipt_date",
            ("contributor_occupation", "contributor_employer_name"),
        ),
    ],
}


class StateRegistersInput(BaseModel):
    name: str
    city: str = ""
    state: str = ""
    zip_code: str = ""


class RegisterEntry(BaseModel):
    """The entries of one register with one address."""

    register_name: str
    person: str
    address: str = ""
    jobs: list[str] = []
    first_year: str = ""
    last_year: str = ""
    same_area: bool = False


class StateRegistersOutput(BaseModel):
    entries: list[RegisterEntry] = []


def _where(reg: Register, first: str, last: str) -> str:
    first, last = (x.upper().replace("'", "''") for x in (first, last))
    if len(reg.names) == 2:
        return (
            f"upper({reg.names[0]}) like '{first}%' "
            f"AND upper({reg.names[1]}) = '{last}'"
        )
    if not reg.last_first:
        return f"upper({reg.names[0]}) like '{first}%{last}'"
    return " OR ".join(
        f"upper({reg.names[0]}) like '{last}{sep}{first}%'" for sep in (" ", ", ")
    )


def _is_person(reg: Register, listed: str, first: str, last: str) -> bool:
    words, given, family = _words(listed), _words(first), _words(last)
    if len(reg.names) == 2 or not reg.last_first:
        return words[: len(given)] == given and words[-len(family) :] == family
    return words[: len(family) + len(given)] == family + given


def _read(reg: Register, inp: StateRegistersInput) -> tuple[list[RegisterEntry], bool]:
    """The entries, and whether the register has more than one page of them."""
    first, *_, last = fold(inp.name).split()
    params: dict[str, str | int] = {
        "$where": _where(reg, first, last),
        "$order": f"{reg.date} DESC",
        "$limit": PAGE,
    }
    # a query on a cold dataset takes up to 30 seconds
    with client(timeout=httpx.Timeout(10.0, read=60.0)) as http:
        resp = http.get(reg.url, params=params)
    resp.raise_for_status()
    rows = resp.json()
    entries: dict[str, RegisterEntry] = {}
    for row in rows:
        person = " ".join(row.get(n) or "" for n in reg.names).strip()
        if not _is_person(reg, person, first, last):
            continue
        *street, city, state, zip_code = (row.get(c) or "" for c in reg.place)
        zip_code = zip_code[:5]
        parts = (" ".join(filter(None, street)), city, f"{state} {zip_code}".strip())
        address = ", ".join(filter(None, parts))
        year = (row.get(reg.date) or "")[:4]
        entry = entries.setdefault(
            " ".join(_words(address)),
            RegisterEntry(
                register_name=reg.label, person=person, address=address, last_year=year
            ),
        )
        entry.first_year = year
        entry.same_area = in_area(city, zip_code, inp.city, inp.zip_code)
        job = " at ".join(filter(None, ((row.get(c) or "").title() for c in reg.job)))
        if (job := job or reg.role) and job not in entry.jobs:
            entry.jobs.append(job)
    return list(entries.values()), len(rows) == PAGE


class StateRegisters(Tool[StateRegistersInput, StateRegistersOutput]):
    name = "state_registers"
    input_type = "name"
    input_schema = StateRegistersInput
    output_schema = StateRegistersOutput
    #: one open-data host per state or city
    vendor = ""

    def to_findings(self, out: StateRegistersOutput) -> list[Finding]:
        return [
            PersonRecord(
                # a namesake can live in the same city
                confidence=(
                    Confidence.POSSIBLE if e.same_area else Confidence.UNVERIFIED
                ),
                severity=Severity.MEDIUM if e.same_area else Severity.INFO,
                dedup_key=f"register:{e.register_name}:{e.person}:{e.address}".lower(),
                title=f"{e.register_name}: {e.address or e.person}",
                register_name=e.register_name,
                person=e.person,
                address=e.address,
                jobs=e.jobs,
                years="-".join(dict.fromkeys([e.first_year, e.last_year])),
            )
            for e in out.entries
        ]

    def run_summary(self, out: StateRegistersOutput) -> str:
        near = sum(e.same_area for e in out.entries)
        return f"{near} entries in the same area, {len(out.entries) - near} elsewhere"

    def _run(
        self, inp: StateRegistersInput, log: structlog.stdlib.BoundLogger
    ) -> StateRegistersOutput:
        registers = REGISTERS.get(state_to_abbrev(inp.state), [])
        if len(inp.name.split()) < 2 or not registers:
            return StateRegistersOutput()
        futures = [
            (r, daemon_future(copy_context().run, _read, r, inp)) for r in registers
        ]
        entries: list[RegisterEntry] = []
        notes = []
        for reg, future in futures:
            try:
                found, more = future.result()
            except Exception as e:
                log.warning(
                    "register failed", register=reg.label, error=type(e).__name__
                )
                notes.append(f"{reg.label} failed")
                continue
            entries += found
            if more:
                notes.append(f"{reg.label}: read the newest {PAGE} entries")
        if len([n for n in notes if n.endswith("failed")]) == len(registers):
            raise RuntimeError("no register answered")
        self.incomplete = "; ".join(notes)
        entries.sort(key=lambda e: not e.same_area)
        log.info("ok", entries=len(entries))
        return StateRegistersOutput(entries=entries)
