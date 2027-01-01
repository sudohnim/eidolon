"""Hudson Rock Cavalier - infostealer log lookup.

Free, no API key required.
GET https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email=EMAIL

Infostealer logs differ fundamentally from breach databases:
- Breaches: one service's user table was stolen
- Stealer logs: malware ran on the victim's machine and exfiltrated ALL saved
  credentials from their browser, plus cookies, session tokens, and installed apps

A hit here means an attacker may have had live session access, not just a
password for one site.
"""

import re

import structlog
from pydantic import BaseModel

from eidolon.core.findings import Confidence, Finding, InfostealerLog, Severity
from eidolon.sources._http import client
from eidolon.sources.base import Tool
from eidolon.sources.inputs import EmailInput, UsernameInput


class StealerLog(BaseModel):
    computer_name: str = ""
    operating_system: str = ""
    date_compromised: str = ""
    malware_family: str = ""
    credential_count: int = 0


class StealerOutput(BaseModel):
    logs: list[StealerLog] = []


CAVALIER_URL = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-"


class Stealer(Tool[EmailInput | UsernameInput, StealerOutput]):
    name = "stealer"
    output_schema = StealerOutput
    vendor = "cavalier.hudsonrock.com"

    def to_findings(self, out: StealerOutput) -> list[Finding]:
        return [
            InfostealerLog(
                dedup_key=(
                    f"stealer:{log.computer_name}:"
                    f"{log.date_compromised}:{log.malware_family}"
                ),
                title=(
                    f"{log.malware_family} infostealer log"
                    + (f" on {log.computer_name}" if log.computer_name else "")
                ),
                severity=Severity.CRITICAL,
                confidence=Confidence.CONFIRMED,
                malware_family=log.malware_family,
                computer_name=log.computer_name,
                date_compromised=log.date_compromised,
                credential_count=log.credential_count,
            )
            for log in out.logs
        ]

    def run_summary(self, out: StealerOutput) -> str:
        return f"{len(out.logs)} computers"

    def _run(
        self, inp: EmailInput | UsernameInput, log: structlog.stdlib.BoundLogger
    ) -> StealerOutput:
        [(kind, value)] = inp.model_dump().items()

        with client() as http:
            resp = http.get(CAVALIER_URL + kind, params={kind: value})
        resp.raise_for_status()

        logs: list[StealerLog] = []
        for raw in resp.json().get("stealers") or []:
            named = raw.get("stealer_family") or ""
            if named.startswith("Generic"):
                named = ""
            named = named or _infer_family(raw.get("malware_path") or "")
            total_creds = (raw.get("total_user_services") or 0) + (
                raw.get("total_corporate_services") or 0
            )
            logs.append(
                StealerLog(
                    computer_name=raw.get("computer_name", ""),
                    operating_system=raw.get("operating_system", ""),
                    date_compromised=str(raw.get("date_compromised") or "")[:10],
                    malware_family=named or "Unknown",
                    credential_count=total_creds,
                )
            )

        log.info("ok", hits=len(logs))
        return StealerOutput(logs=logs)


class StealerUsername(Stealer):
    """The same logs by username, which can belong to other people too."""

    name = "stealer_username"

    def to_findings(self, out: StealerOutput) -> list[Finding]:
        return [
            Finding(
                kind="stealer_username",
                dedup_key=(
                    f"stealer_username:{log.computer_name}:{log.date_compromised}"
                ),
                title=f"{log.operating_system or 'Computer'}, {log.date_compromised}",
                severity=Severity.HIGH,
                confidence=Confidence.UNVERIFIED,
                payload={"credential_count": log.credential_count},
            )
            for log in out.logs
        ]


#: "redline.exe" and "RedLineClient", but not "metadata"
_FAMILY = re.compile(
    r"(?<![a-z])(redline|vidar|raccoon|azorult|lumma|stealc|meta(?![a-z]))", re.I
)


def _infer_family(malware_path: str) -> str:
    found = _FAMILY.search(malware_path)
    return found[0].capitalize() if found else ""
