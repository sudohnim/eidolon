"""US election donations: the home address, employer and job of a donor.

The Federal Election Commission publishes each donation above 200 USD with
these data. Free: without FEC_API_KEY it uses the shared, slower DEMO_KEY.
"""

from __future__ import annotations

import structlog
from pydantic import BaseModel

from eidolon import config
from eidolon.core.findings import Confidence, Finding, PersonRecord, Severity
from eidolon.sources._http import client
from eidolon.sources.base import Tool
from eidolon.sources.broker_scan import state_to_abbrev
from eidolon.sources.ny_corporations import _words, other_middle
from eidolon.sources.places import in_area
from eidolon.utils import given_names

FEC_URL = "https://api.open.fec.gov/v1/schedules/schedule_a/"
PAGE = 100


class FecInput(BaseModel):
    name: str
    city: str = ""
    state: str = ""
    zip_code: str = ""


class Donor(BaseModel):
    """The donations from one address."""

    name: str
    address: str = ""
    jobs: list[str] = []
    first_year: str = ""
    last_year: str = ""
    donations: int = 0
    same_area: bool = False


class FecOutput(BaseModel):
    donors: list[Donor] = []


def _same_person(wanted: list[str], listed: str) -> bool:
    """The register writes "LAST, FIRST MIDDLE"."""
    last, _, first = listed.partition(",")
    return _words(last) == wanted[-1:] and bool(
        set(_words(first)[:1]) & set(given_names(wanted[0]))
    )


def _job(row: dict) -> str:
    job = (row.get("contributor_occupation") or "").title()
    employer = (row.get("contributor_employer") or "").title()
    return " at ".join(x for x in (job, employer) if x)


class Fec(Tool[FecInput, FecOutput]):
    name = "fec"
    input_type = "name"
    input_schema = FecInput
    output_schema = FecOutput
    vendor = "api.open.fec.gov"

    def to_findings(self, out: FecOutput) -> list[Finding]:
        return [
            PersonRecord(
                # a namesake can live in the same city
                confidence=(
                    Confidence.POSSIBLE if d.same_area else Confidence.UNVERIFIED
                ),
                severity=Severity.MEDIUM if d.same_area else Severity.INFO,
                dedup_key=f"fec:{d.name}:{d.address}".lower(),
                title=f"Donation record: {d.address or d.name}",
                register_name="US election donations",
                person=d.name,
                address=d.address,
                jobs=d.jobs,
                years="-".join(dict.fromkeys([d.first_year, d.last_year])),
            )
            for d in out.donors
        ]

    def run_summary(self, out: FecOutput) -> str:
        near = sum(d.same_area for d in out.donors)
        return f"{near} addresses in the same area, {len(out.donors) - near} for others"

    def _run(self, inp: FecInput, log: structlog.stdlib.BoundLogger) -> FecOutput:
        wanted = _words(inp.name)
        if len(wanted) < 2:
            return FecOutput()
        wanted = [wanted[0], wanted[-1]]
        params: dict[str, str | int | list[str]] = {
            "api_key": config.get("FEC_API_KEY") or "DEMO_KEY",
            "contributor_name": [
                f"{wanted[1]}, {first}" for first in given_names(wanted[0])
            ],
            "is_individual": "true",
            "sort": "-contribution_receipt_date",
            "per_page": PAGE,
        }
        if inp.state:
            params["contributor_state"] = state_to_abbrev(inp.state).upper()
        with client() as http:
            resp = http.get(FEC_URL, params=params)
        if resp.status_code == 429:
            wait = resp.headers.get("retry-after", "")
            minutes = f" for {-(-int(wait) // 60)} minutes" if wait.isdigit() else ""
            raise RuntimeError(
                f"no requests left{minutes}"
                + (
                    ""
                    if config.get("FEC_API_KEY")
                    else ". A free FEC_API_KEY prevents this: "
                    "https://api.data.gov/signup/"
                )
            )
        resp.raise_for_status()
        body = resp.json()

        donors: dict[str, Donor] = {}
        for row in body["results"]:
            name = row.get("contributor_name") or ""
            if not _same_person(wanted, name):
                continue
            city, zip_code = row.get("contributor_city"), row.get("contributor_zip")
            street = [row.get(f"contributor_street_{n}") for n in (1, 2)]
            state = f"{row.get('contributor_state') or ''} {(zip_code or '')[:5]}"
            address = ", ".join(p for p in (*street, city, state.strip()) if p)
            year = (row.get("contribution_receipt_date") or "")[:4]
            donor = donors.setdefault(
                " ".join(_words(address)),
                Donor(name=name, address=address, last_year=year),
            )
            donor.first_year = year
            donor.donations += 1
            donor.same_area = in_area(
                city or "", zip_code or "", inp.city, inp.zip_code
            )
            if (job := _job(row)) and job not in donor.jobs:
                donor.jobs.append(job)
        total = body.get("pagination", {}).get("count") or 0
        if total > PAGE:
            self.incomplete = f"read the newest {PAGE} of {total} donations"
        for donor in donors.values():
            donor.same_area &= not other_middle(inp.name, donor.name)
        found = sorted(donors.values(), key=lambda d: not d.same_area)
        log.info("ok", donors=len(found))
        return FecOutput(donors=found)
