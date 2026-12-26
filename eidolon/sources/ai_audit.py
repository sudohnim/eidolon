from typing import Literal, cast

import structlog
from pydantic import BaseModel

from eidolon.core.findings import (
    AiTrainingHit,
    Finding,
    Severity,
)
from eidolon.sources.base import Tool
from eidolon.utils import load_data


class AiAuditInput(BaseModel):
    platforms: list[str]


class AiPlatformPolicy(BaseModel):
    platform_id: str
    display_name: str
    opt_out_available: bool
    risk_level: Literal["high", "medium", "low"]
    opt_out_url: str


class AiAuditOutput(BaseModel):
    platforms_found: list[AiPlatformPolicy] = []


class AiAudit(Tool[AiAuditInput, AiAuditOutput]):
    name = "ai_audit"
    vendor = "offline"
    input_schema = AiAuditInput
    output_schema = AiAuditOutput
    #: local policy DB audit — no network
    vendor = ""

    def _input_value(self, inp: AiAuditInput) -> str:
        return ",".join(inp.platforms)

    def to_findings(self, out: AiAuditOutput) -> list[Finding]:
        """One AiTrainingHit per platform the target uses that trains on
        consumer data; carries the deterministic opt-out path when one exists."""
        severity_by_risk = {
            "high": Severity.HIGH,
            "medium": Severity.MEDIUM,
            "low": Severity.LOW,
        }
        findings: list[Finding] = []
        for p in out.platforms_found:
            findings.append(
                AiTrainingHit(
                    dedup_key=f"ai:{p.platform_id}",
                    title=p.display_name or p.platform_id,
                    severity=severity_by_risk.get(p.risk_level, Severity.LOW),
                    platform=p.platform_id,
                    display_name=p.display_name,
                    risk_level=p.risk_level,
                    opt_out_available=p.opt_out_available,
                    opt_out_url=p.opt_out_url,
                )
            )
        return findings

    def run_summary(self, out: AiAuditOutput) -> str:
        high = sum(p.risk_level == "high" for p in out.platforms_found)
        return f"{high} high-risk platforms"

    def _run(
        self, inp: AiAuditInput, log: structlog.stdlib.BoundLogger
    ) -> AiAuditOutput:
        db = cast(dict, load_data("ai_policies.json"))
        platform_data = db["platforms"]

        found: list[AiPlatformPolicy] = []
        for platform_id in inp.platforms:
            entry = platform_data.get(platform_id.lower())
            if entry:
                found.append(AiPlatformPolicy(**entry))

        log.info("ok", found=len(found))
        return AiAuditOutput(platforms_found=found)
