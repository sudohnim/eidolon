from datetime import date
from urllib.parse import quote

import structlog
from pydantic import BaseModel, ConfigDict
from pydantic.alias_generators import to_pascal

from eidolon import config
from eidolon.core.findings import Breach, Confidence, Finding, Severity
from eidolon.sources._http import client
from eidolon.sources.base import Tool
from eidolon.sources.inputs import EmailInput


class BreachRecord(BaseModel):
    model_config = ConfigDict(alias_generator=to_pascal, populate_by_name=True)

    name: str
    title: str = ""
    domain: str = ""
    breach_date: str = ""
    data_classes: list[str] = []
    is_verified: bool = False
    is_fabricated: bool = False
    is_spam_list: bool = False
    is_malware: bool = False


def _note(b: BreachRecord) -> str:
    if b.is_fabricated:
        return "Have I Been Pwned says that this data is false"
    if b.is_malware:
        return "Malware on computers copied this data"
    if b.is_spam_list:
        return "A list for spam, not a break-in"
    return "" if b.is_verified else "Nobody could prove that this data is real"


class HibpOutput(BaseModel):
    breaches: list[BreachRecord] = []


class Hibp(Tool[EmailInput, HibpOutput]):
    name = "hibp"
    requires = ["HIBP_API_KEY"]
    output_schema = HibpOutput
    vendor = "haveibeenpwned.com"

    def to_findings(self, out: HibpOutput) -> list[Finding]:
        """One Breach per HIBP breach record; password-class breaches rank HIGH,
        spam lists LOW, everything else MEDIUM."""
        findings: list[Finding] = []
        for b in out.breaches:
            name = b.name or b.title
            if not name:
                continue
            raw_date = (b.breach_date or "").strip()[:10]
            try:
                breach_date = date.fromisoformat(raw_date) if raw_date else None
            except ValueError:  # malformed date — keep the fact, drop the date
                breach_date = None
            pw_class = any("password" in c.lower() for c in b.data_classes)
            severity = (
                Severity.LOW
                if b.is_fabricated or b.is_spam_list
                else Severity.HIGH if pw_class or b.is_malware else Severity.MEDIUM
            )
            facts = {
                "note": _note(b),
                "fabricated": b.is_fabricated,
                # stolen logins from many sites have no site
                "collection": not b.domain,
            }
            findings.append(
                Breach(
                    dedup_key=f"breach:{name}",
                    title=b.title or name,
                    severity=severity,
                    confidence=(
                        Confidence.POSSIBLE if b.is_fabricated else Confidence.CONFIRMED
                    ),
                    breach_date=breach_date,
                    data_classes=list(b.data_classes),
                    is_spam_list=b.is_spam_list,
                    payload={k: v for k, v in facts.items() if v},
                )
            )
        return findings

    def run_summary(self, out: HibpOutput) -> str:
        return f"{len(out.breaches)} breaches"

    def _run(self, inp: EmailInput, log: structlog.stdlib.BoundLogger) -> HibpOutput:
        api_key = config.get("HIBP_API_KEY")
        url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote(inp.email)}"
        headers = {"hibp-api-key": api_key}
        params = {"truncateResponse": "false"}

        with client() as http:
            resp = http.get(url, headers=headers, params=params)

        if resp.status_code == 404:
            return HibpOutput()

        resp.raise_for_status()
        breaches = [BreachRecord.model_validate(b) for b in resp.json()]
        log.info("ok", breach_count=len(breaches))
        return HibpOutput(breaches=breaches)
