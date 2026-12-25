"""HackerTarget: the host names of a domain that other people looked up. Free,
for about 50 requests a day. It finds names that never had a certificate."""

from __future__ import annotations

import structlog
from pydantic import BaseModel

from eidolon.core.findings import Finding, Severity
from eidolon.sources._http import client
from eidolon.sources.base import Tool

URL = "https://api.hackertarget.com/hostsearch/"


class HostSearchInput(BaseModel):
    domain: str


class HostSearchOutput(BaseModel):
    names: list[str] = []


class HostSearch(Tool[HostSearchInput, HostSearchOutput]):
    name = "hostsearch"
    input_schema = HostSearchInput
    output_schema = HostSearchOutput
    input_type = "domain"
    vendor = "api.hackertarget.com"

    def _input_value(self, inp: HostSearchInput) -> str:
        return inp.domain

    def to_findings(self, out: HostSearchOutput) -> list[Finding]:
        return [
            Finding(
                kind="subdomain",
                dedup_key=f"subdomain:{name}",
                title=name,
                severity=Severity.INFO,
            )
            for name in out.names
        ]

    def run_summary(self, out: HostSearchOutput) -> str:
        return f"{len(out.names)} names"

    def _run(
        self, inp: HostSearchInput, log: structlog.stdlib.BoundLogger
    ) -> HostSearchOutput:
        with client() as http:
            resp = http.get(URL, params={"q": inp.domain})
        resp.raise_for_status()
        rows = [line.partition(",")[0].lower() for line in resp.text.splitlines()]
        names = [r for r in rows if r.endswith(f".{inp.domain}")]
        # an error is plain text with the status 200
        if not names and "no records found" not in resp.text.lower():
            if "," not in resp.text:
                raise RuntimeError(resp.text.strip()[:100] or "empty answer")
        log.info("ok", name_count=len(names))
        return HostSearchOutput(names=sorted(set(names)))
