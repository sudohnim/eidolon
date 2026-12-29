"""New York company register: active companies by person or by company name.

Open data of the New York Department of State, free and without a key.
"""

from __future__ import annotations

import re

import structlog
from pydantic import BaseModel

from eidolon.core.findings import Confidence, CorporateRecord, Finding
from eidolon.core.names import fold, given_names, name_words, same_person
from eidolon.core.places import WHOLE_CITY, borough
from eidolon.sources._http import client
from eidolon.sources.base import Tool
from eidolon.sources.inputs import NameInput

NY_URL = "https://data.ny.gov/resource/n9v6-gdp6.json"
MAX_ROWS = 1000
MAX_RECORDS = 20

_ROLES = {
    "chairman": "chief executive",
    "registered_agent": "registered agent",
    "dos_process": "legal contact",
}
_COUNTIES = {
    "brooklyn": "kings",
    "manhattan": "new york",
    "staten island": "richmond",
}


class NyCorporationsInput(NameInput):
    #: the name is that of a company, not of a person
    company: bool = False


class NyCompany(BaseModel):
    company_name: str
    company_number: str = ""
    county: str = ""
    start_date: str = ""
    person: str = ""
    role: str = ""
    address: str = ""
    #: the company or the person is in the city that the user gave
    same_area: bool = False


class NyCorporationsOutput(BaseModel):
    records: list[NyCompany] = []


def _company(row: dict, prefix: str) -> NyCompany:
    address = [f"address_{n}" for n in (1, 2)] + ["city", "state", "zip"]
    person = row.get(f"{prefix}_name", "")
    parts = [row.get(f"{prefix}_{field}", "") for field in address]
    return NyCompany(
        company_name=row["current_entity_name"],
        company_number=row.get("dos_id", ""),
        county=row.get("county", ""),
        start_date=row.get("initial_dos_filing_date", "")[:10],
        person=person,
        role=_ROLES[prefix],
        address=", ".join(p for p in parts if p and p != person),
    )


class NyCorporations(Tool[NyCorporationsInput, NyCorporationsOutput]):
    name = "ny_corporations"
    output_schema = NyCorporationsOutput
    vendor = "data.ny.gov"

    def to_findings(self, out: NyCorporationsOutput) -> list[Finding]:
        return [
            CorporateRecord(
                # the search matches on name only: a namesake is likely
                confidence=(
                    Confidence.POSSIBLE if r.same_area else Confidence.UNVERIFIED
                ),
                dedup_key=f"corp:{r.company_name}:{r.company_number}",
                title=r.company_name,
                company_name=r.company_name,
                company_number=r.company_number,
                role=r.role,
                jurisdiction="US/NY",
                status="active",
                start_date=r.start_date,
                url=f"{NY_URL}?dos_id={r.company_number}",
                address=r.address,
                payload={"person": r.person},
            )
            for r in out.records
        ]

    def check(self, inp: NyCorporationsInput) -> None:
        if not inp.company:
            inp.need_full_name()

    def run_summary(self, out: NyCorporationsOutput) -> str:
        return f"{len(out.records)} companies"

    def _run(
        self, inp: NyCorporationsInput, log: structlog.stdlib.BoundLogger
    ) -> NyCorporationsOutput:
        words = name_words(inp.name)
        # O'Neil is "neil" here, because the register can have it with the mark
        used = re.findall(r"[a-z0-9]+", fold(inp.name).lower())
        used = used if inp.company else [used[0], used[-1]]
        firsts = [used[0]] if inp.company else given_names(used[0])
        patterns = [
            "%".join(["", *(w.upper() for w in (first, *used[1:])), ""])
            for first in firsts
        ]
        fields = ["current_entity"] if inp.company else list(_ROLES)
        where = " OR ".join(
            f"upper({f}_name) like '{pattern}'" for f in fields for pattern in patterns
        )
        with client() as http:
            resp = http.get(NY_URL, params={"$where": where, "$limit": MAX_ROWS})
        resp.raise_for_status()
        rows = resp.json()

        city = inp.city.strip().lower()
        area = borough(city) or city
        near = {city, _COUNTIES.get(area, area)}
        if city in WHOLE_CITY:
            near = {"new york", "queens", "bronx", "kings", "richmond"}
        records = []
        for row in rows:
            if inp.company:
                if name_words(row["current_entity_name"]) != words:
                    continue
                prefix = "chairman" if row.get("chairman_name") else "dos_process"
            else:
                match = (
                    p for p in _ROLES if same_person(inp.name, row.get(f"{p}_name", ""))
                )
                prefix = next(match, "")
            if not prefix:
                continue
            record = _company(row, prefix)
            places = {row.get(f"{prefix}_city", "").lower(), record.county.lower()}
            record.same_area = bool(near & places - {""})
            records.append(record)
        records.sort(key=lambda r: (not r.same_area, r.company_name))
        notes = []
        if len(rows) == MAX_ROWS:
            notes.append(f"read the first {MAX_ROWS} entries")
        if len(records) > MAX_RECORDS:
            notes.append(f"shows {MAX_RECORDS} of {len(records)} companies")
        self.incomplete = "; ".join(notes)
        log.info("ok", records=len(records))
        return NyCorporationsOutput(records=records[:MAX_RECORDS])
