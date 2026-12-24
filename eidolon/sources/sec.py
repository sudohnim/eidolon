"""US securities filings: companies that name a person as officer or owner.

The SEC full-text search is free, without a key, and covers 2001 and later.
Only the forms below count, because they name just these persons by law.
"""

from __future__ import annotations

import re

import structlog
from pydantic import BaseModel

from eidolon.core.findings import Confidence, CorporateRecord, Finding
from eidolon.sources._http import client
from eidolon.sources.base import Tool
from eidolon.sources.fec import FecInput
from eidolon.sources.ny_corporations import _words, same_person
from eidolon.sources.places import BOROUGHS, in_area
from eidolon.utils import fold, given_names

SEARCH_URL = "https://efts.sec.gov/LATEST/search-index"
MAX_COMPANIES = 20
ROLES = {
    "D": "officer, director or promoter",
    "3": "officer, director or large owner",
    "4": "officer, director or large owner",
    "5": "officer, director or large owner",
}


class SecCompany(BaseModel):
    company_name: str
    cik: str
    role: str
    #: "San Francisco, CA"
    location: str = ""
    first_year: str = ""
    last_year: str = ""
    same_area: bool = False


class SecOutput(BaseModel):
    companies: list[SecCompany] = []


def _is_target(name: str, listed: str) -> bool:
    """The register writes a person as "COOK TIMOTHY D"."""
    last, *given = _words(listed) or [""]
    return same_person(name, " ".join([*given, last]))


class Sec(Tool[FecInput, SecOutput]):
    name = "sec"
    input_type = "name"
    input_schema = FecInput
    output_schema = SecOutput
    vendor = "efts.sec.gov"

    def to_findings(self, out: SecOutput) -> list[Finding]:
        return [
            CorporateRecord(
                confidence=(
                    Confidence.POSSIBLE if c.same_area else Confidence.UNVERIFIED
                ),
                dedup_key=f"corp:{c.company_name}:{c.cik}".lower(),
                title=c.company_name,
                company_name=c.company_name,
                role=c.role,
                jurisdiction="SEC filings "
                + "-".join(dict.fromkeys([c.first_year, c.last_year])),
                address=c.location,
                payload={
                    "url": "https://www.sec.gov/cgi-bin/browse-edgar"
                    f"?action=getcompany&CIK={c.cik}"
                },
            )
            for c in out.companies
        ]

    def run_summary(self, out: SecOutput) -> str:
        near = sum(c.same_area for c in out.companies)
        return f"{near} companies in the same area, {len(out.companies) - near} other"

    def _run(self, inp: FecInput, log: structlog.stdlib.BoundLogger) -> SecOutput:
        words = re.findall(r"[\w'-]+", fold(inp.name))
        if len(words) < 2:
            return SecOutput()
        first, last = words[0], words[-1]
        phrases = [
            f'"{phrase}"'
            for given in given_names(first)
            for phrase in (f"{given} {last}", f"{last} {given}")
        ]
        params = {"q": " OR ".join(phrases), "forms": ",".join(ROLES)}
        with client() as http:
            resp = http.get(SEARCH_URL, params=params)
        hits = resp.raise_for_status().json()["hits"]

        found: dict[str, SecCompany] = {}
        for filing in (hit["_source"] for hit in hits["hits"]):
            form = filing["root_forms"][0]
            filers = list(
                zip(filing["display_names"], filing["biz_locations"], filing["ciks"])
            )
            # a lawyer also signs these forms, but is not a filer
            if form != "D" and not any(_is_target(inp.name, f[0]) for f in filers):
                continue
            year = filing["file_date"][:4]
            for listed, location, cik in filers:
                # only a company has a business location
                if not location or _is_target(inp.name, listed):
                    continue
                company = found.setdefault(
                    cik,
                    SecCompany(
                        company_name=re.sub(r"\s+\(.*", "", listed),
                        cik=cik,
                        role=ROLES[form],
                        location=location,
                        first_year=year,
                        last_year=year,
                    ),
                )
                company.first_year = min(company.first_year, year)
                company.last_year = max(company.last_year, year)
                city = location.rpartition(",")[0]
                company.same_area = in_area(city, "", inp.city) or (
                    {city.lower(), inp.city.strip().lower()} <= BOROUGHS
                )
        companies = sorted(
            found.values(), key=lambda c: (c.same_area, c.last_year), reverse=True
        )
        notes = []
        if hits["total"]["value"] > len(hits["hits"]):
            notes.append(
                f"read {len(hits['hits'])} of {hits['total']['value']} filings"
            )
        if len(companies) > MAX_COMPANIES:
            notes.append(f"shows {MAX_COMPANIES} of {len(companies)} companies")
        self.incomplete = "; ".join(notes)
        log.info("ok", companies=len(companies))
        return SecOutput(companies=companies[:MAX_COMPANIES])
