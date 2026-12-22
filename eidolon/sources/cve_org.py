"""CVE.org: the official record of each CVE, by its ID."""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor

import httpx
import structlog
from pydantic import BaseModel

from eidolon.core.findings import Finding
from eidolon.sources._http import client
from eidolon.sources.base import Tool
from eidolon.sources.nvd import CveMatch, english, to_severity

CVE_URL = "https://cveawg.mitre.org/api/cve/"
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")


class CveOrgInput(BaseModel):
    cve_ids: list[str]


class CveOrgOutput(BaseModel):
    cves: list[CveMatch] = []
    failed: list[str] = []


def _to_match(cve_id: str, record: dict) -> CveMatch:
    cna = record["containers"]["cna"]
    metrics = [
        m
        for container in [cna, *record["containers"].get("adp", [])]
        for m in container.get("metrics") or []
    ]
    scores = [v for m in metrics for k, v in m.items() if k.startswith("cvss")]
    return CveMatch(
        cve_id=cve_id,
        cvss=scores[0].get("baseScore") if scores else None,
        severity=to_severity(scores[0].get("baseSeverity") if scores else ""),
        exploited=any((m.get("other") or {}).get("type") == "kev" for m in metrics),
        summary=english(cna.get("descriptions")),
    )


class CveOrg(Tool[CveOrgInput, CveOrgOutput]):
    name = "cve_org"
    input_type = "org"
    input_schema = CveOrgInput
    output_schema = CveOrgOutput
    vendor = "cveawg.mitre.org"

    def _input_value(self, inp: CveOrgInput) -> str:
        return f"{len(inp.cve_ids)} CVE IDs"

    def to_findings(self, out: CveOrgOutput) -> list[Finding]:
        return [c.to_finding() for c in out.cves]

    def run_summary(self, out: CveOrgOutput) -> str:
        failed = f", {len(out.failed)} not read" if out.failed else ""
        return f"{len(out.cves)} CVE records{failed}"

    def _run(self, inp: CveOrgInput, log: structlog.stdlib.BoundLogger) -> CveOrgOutput:
        ids = [i for i in dict.fromkeys(inp.cve_ids) if _CVE_RE.fullmatch(i)]
        with client() as http, ThreadPoolExecutor(8) as pool:

            def fetch(cve_id: str) -> dict | None:
                try:
                    resp = http.get(CVE_URL + cve_id)
                    resp.raise_for_status()
                    return resp.json()
                except httpx.HTTPError:
                    return None

            records = dict(zip(ids, pool.map(fetch, ids)))
        failed = [i for i, r in records.items() if r is None]
        if ids and len(failed) == len(ids):
            raise RuntimeError("CVE.org did not answer")
        log.info("ok", cves=len(ids) - len(failed), failed=len(failed))
        return CveOrgOutput(
            cves=[
                _to_match(i, r)
                for i, r in records.items()
                if r and r["cveMetadata"]["state"] == "PUBLISHED"
            ],
            failed=failed,
        )
