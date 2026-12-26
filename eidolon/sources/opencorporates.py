"""OpenCorporates — officer/director records (opencorporates.com).

Business registrations across 140+ jurisdictions. Requires a free
OPENCORPORATES_API_KEY. Returns company name, role, jurisdiction, and status
for a person's name.
"""

import httpx
import structlog
from pydantic import BaseModel

from eidolon import config
from eidolon.sources._http import client
from eidolon.sources.base import Tool
from eidolon.sources.inputs import NameInput

OPENCORPORATES_OFFICERS_URL = "https://api.opencorporates.com/v0.4/officers/search"


class CorporateRecord(BaseModel):
    company_name: str
    role: str
    company_number: str = ""
    jurisdiction: str = ""
    status: str = ""
    start_date: str = ""
    end_date: str = ""
    source_url: str = ""


class OpenCorporatesOutput(BaseModel):
    records: list[CorporateRecord] = []


class OpenCorporates(Tool[NameInput, OpenCorporatesOutput]):
    name = "opencorporates"
    requires = ["OPENCORPORATES_API_KEY"]
    output_schema = OpenCorporatesOutput
    vendor = "api.opencorporates.com"

    def _run(
        self, inp: NameInput, log: structlog.stdlib.BoundLogger
    ) -> OpenCorporatesOutput:
        api_key = config.get("OPENCORPORATES_API_KEY")

        with client(
            timeout=httpx.Timeout(connect=5.0, read=30.0, write=30.0, pool=10.0)
        ) as http:
            resp = http.get(
                OPENCORPORATES_OFFICERS_URL,
                params={"q": inp.name, "per_page": "10", "api_token": api_key},
            )
        resp.raise_for_status()
        data = resp.json()
        items = data.get("results", {}).get("officers") or data.get("officers") or []

        total = (data.get("results") or {}).get("total_count") or 0
        self._note_missing(total, len(items), "company roles")

        records = []
        for item in items:
            officer = item.get("officer", item)
            company = officer.get("company") or {}
            raw_jur = (
                company.get("jurisdiction_code")
                or officer.get("jurisdiction_code")
                or ""
            )
            records.append(
                CorporateRecord(
                    company_name=(
                        company.get("name") or officer.get("company_name") or ""
                    ),
                    role=officer.get("position") or officer.get("role") or "",
                    company_number=company.get("company_number") or "",
                    jurisdiction=raw_jur.upper().replace("_", "/") if raw_jur else "",
                    status=company.get("current_status") or "",
                    start_date=officer.get("start_date") or "",
                    end_date=officer.get("end_date") or "",
                    source_url=(
                        f"https://opencorporates.com{officer['opencorporates_url']}"
                        if officer.get("opencorporates_url")
                        else ""
                    ),
                )
            )
        log.info("ok", records=len(records))
        return OpenCorporatesOutput(records=records)
