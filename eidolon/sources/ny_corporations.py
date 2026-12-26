"""New York company register: active companies by person or by company name.

Open data of the New York Department of State, free and without a key.
"""

from __future__ import annotations

import re

import structlog
from pydantic import BaseModel

from eidolon.core.findings import Confidence, CorporateRecord, Finding
from eidolon.sources._http import client
from eidolon.sources.base import Tool
from eidolon.sources.places import WHOLE_CITY
from eidolon.utils import fold, given_names

NY_URL = "https://data.ny.gov/resource/n9v6-gdp6.json"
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
    "the bronx": "bronx",
}


class NyCorporationsInput(BaseModel):
    #: a person, or a company when ``company`` is true
    name: str
    city: str = ""
    company: bool = False


class NyCompany(BaseModel):
    company_name: str
    company_number: str = ""
    entity_type: str = ""
    county: str = ""
    start_date: str = ""
    person: str = ""
    role: str = ""
    address: str = ""
    #: the company or the person is in the city that the user gave
    same_area: bool = False


class NyCorporationsOutput(BaseModel):
    records: list[NyCompany] = []


def _words(text: str) -> list[str]:
    return re.findall(r"[a-z0-9]+", fold(text).lower().replace("'", ""))


def same_person(name: str, listed: str) -> bool:
    """First name before last name, as whole words; middle names can differ and
    the first name can be a short form."""
    wanted, words = _words(name), _words(listed)
    if len(wanted) < 2:
        return False
    return any(
        first in words and wanted[-1] in words[words.index(first) + 1 :]
        for first in given_names(wanted[0])
    )


#: a word after the first name that is not a middle name
NO_MIDDLE = frozenset(
    "jr sr ii iii iv tr trs trust trustee trustees estate est heirs etal et etux "
    "living revocable family life rev md phd esq".split()
)


def other_middle(name: str, listed: str) -> bool:
    """Whether the entry shows a middle name that is not the one of the target."""
    first, *middle, last = _words(name) or [""] * 2
    if not middle:
        return False
    for part in re.split(r"[&/]|\band\b", listed, flags=re.I):
        words = _words(part)
        at = next((words.index(g) for g in given_names(first) if g in words), None)
        after = words[at + 1 :][:1] if at is not None else []
        if after and after[0] != last and after[0] not in NO_MIDDLE:
            short, long = sorted((after[0], middle[0]), key=len)
            return not long.startswith(short)
    return False


def _company(row: dict, prefix: str) -> NyCompany:
    address = [f"address_{n}" for n in (1, 2)] + ["city", "state", "zip"]
    person = row.get(f"{prefix}_name", "")
    parts = [row.get(f"{prefix}_{field}", "") for field in address]
    return NyCompany(
        company_name=row["current_entity_name"],
        company_number=row.get("dos_id", ""),
        entity_type=row.get("entity_type", "").lower(),
        county=row.get("county", ""),
        start_date=row.get("initial_dos_filing_date", "")[:10],
        person=person,
        role=_ROLES[prefix],
        address=", ".join(p for p in parts if p and p != person),
    )


class NyCorporations(Tool[NyCorporationsInput, NyCorporationsOutput]):
    name = "ny_corporations"
    input_type = "name"
    input_schema = NyCorporationsInput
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
                role=r.role,
                jurisdiction="US/NY",
                status="active",
                address=r.address,
                payload={"person": r.person},
            )
            for r in out.records
        ]

    def run_summary(self, out: NyCorporationsOutput) -> str:
        return f"{len(out.records)} companies"

    def _run(
        self, inp: NyCorporationsInput, log: structlog.stdlib.BoundLogger
    ) -> NyCorporationsOutput:
        words = _words(inp.name)
        if not words or (len(words) < 2 and not inp.company):
            return NyCorporationsOutput()
        # O'Neil is "neil" here, because the register can have it with the mark
        used = re.findall(r"[a-z0-9]+", inp.name.lower())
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
            resp = http.get(NY_URL, params={"$where": where, "$limit": "1000"})
        resp.raise_for_status()

        city = inp.city.strip().lower()
        near = {city, _COUNTIES.get(city, city)}
        if city in WHOLE_CITY:
            near = {"new york", "queens", "bronx", "kings", "richmond"}
        records = []
        for row in resp.json():
            if inp.company:
                if _words(row["current_entity_name"]) != words:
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
        if len(records) > MAX_RECORDS:
            self.incomplete = f"shows {MAX_RECORDS} of {len(records)} companies"
        log.info("ok", records=len(records))
        return NyCorporationsOutput(records=records[:MAX_RECORDS])
