"""Public records: US federal courts, company roles and New York companies."""

import re

import structlog
from pydantic import BaseModel

from eidolon.core.findings import (
    Confidence,
)
from eidolon.core.findings import CorporateRecord as CorporateRecordFinding
from eidolon.core.findings import (
    CourtRecord,
    Finding,
    Severity,
)
from eidolon.core.logging import get_logger
from eidolon.core.places import state_code
from eidolon.sources.base import Tool
from eidolon.sources.courtlistener import CourtCase, CourtListener
from eidolon.sources.inputs import NameInput
from eidolon.sources.ny_corporations import (
    NyCompany,
    NyCorporations,
    NyCorporationsInput,
    NyCorporationsOutput,
)
from eidolon.sources.opencorporates import CorporateRecord, OpenCorporates


class PublicRecordsOutput(BaseModel):
    court_cases: list[CourtCase] = []
    corporate_records: list[CorporateRecord] = []
    ny_companies: list[NyCompany] = []


class PublicRecords(Tool[NameInput, PublicRecordsOutput]):
    """Composite source: court dockets + company roles."""

    name = "public_records"
    output_schema = PublicRecordsOutput
    #: multi-vendor composite (courtlistener.com, opencorporates.com, data.ny.gov)
    vendor = ""

    def run(self, inp: NameInput) -> PublicRecordsOutput:
        # Composite: no single fixture — each vendor loads its own in TEST_MODE.
        log = get_logger(f"eidolon.sources.{self.name}").bind(tool=self.name)
        return self._run(inp, log)

    def _run(
        self, inp: NameInput, log: structlog.stdlib.BoundLogger
    ) -> PublicRecordsOutput:
        # Sanitise name — strip anything that looks like SQL/URL injection
        name = re.sub(r"[^\w\s\-.']", "", inp.name).strip()
        inp = inp.model_copy(update={"name": name})

        calls: list[tuple[Tool, BaseModel]] = [
            (CourtListener(), inp),
            (OpenCorporates(), inp),
        ]
        if state_code(inp.state) == "ny":
            ny = NyCorporationsInput(**inp.model_dump())
            calls.append((NyCorporations(), ny))
        court, corp, *registers = self._run_vendors(calls)
        cases: list[CourtCase] = court.cases if court else []
        records: list[CorporateRecord] = corp.records if corp else []
        registered = [r for register in registers if register for r in register.records]

        return PublicRecordsOutput(
            court_cases=cases,
            corporate_records=records,
            ny_companies=registered,
        )

    def to_findings(self, out: PublicRecordsOutput) -> list[Finding]:
        """CourtRecord per case + CorporateRecord per company role — public
        record facts, INFO severity (presence, not exposure)."""
        findings: list[Finding] = [
            CourtRecord(
                confidence=Confidence.UNVERIFIED,
                dedup_key=f"court:{c.case_name}:{c.docket_number}",
                title=c.case_name,
                severity=Severity.INFO,
                case_name=c.case_name,
                court=c.court,
                date_filed=c.date_filed,
                nature_of_suit=c.nature_of_suit,
            )
            for c in out.court_cases
            if c.case_name
        ]
        findings += [
            CorporateRecordFinding(
                # officer search matches on name only — namesake-prone
                confidence=Confidence.UNVERIFIED,
                dedup_key=f"corp:{r.company_name}:{r.company_number}",
                title=r.company_name,
                severity=Severity.INFO,
                company_name=r.company_name,
                role=r.role,
                jurisdiction=r.jurisdiction,
                status=r.status,
            )
            for r in out.corporate_records
            if r.company_name
        ]
        register = NyCorporationsOutput(records=out.ny_companies)
        return findings + NyCorporations().to_findings(register)

    def run_summary(self, out: PublicRecordsOutput) -> str:
        companies = len(out.corporate_records) + len(out.ny_companies)
        if not (out.court_cases or companies):
            return ""
        return f"{len(out.court_cases)} court cases, {companies} corporate records"
