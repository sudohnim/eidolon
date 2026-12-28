"""Paste site search via HIBP /pasteAccount endpoint.

HIBP monitors Pastebin, Pastie, and other major paste services and exposes
a dedicated paste lookup endpoint. We already have the HIBP API key so this
costs nothing extra and is far more reliable than scraping psbdmp.ws.

  GET https://haveibeenpwned.com/api/v3/pasteaccount/{email}
  Auth: hibp-api-key header
  200 -> list of paste objects (source, id, title, date, email_count)
  404 -> no pastes found (treat as success with empty list)

HIBP does not expose paste content, so credential extraction (email:password
lines) is not possible here. What we get: which paste services the email
appeared in, when, and approximately how many addresses were in each paste.
"""

from datetime import datetime, timezone
from urllib.parse import quote

import structlog
from pydantic import BaseModel

from eidolon import config
from eidolon.core.findings import Confidence, Finding
from eidolon.core.findings import Paste as PasteFinding
from eidolon.core.findings import Severity
from eidolon.sources._http import client
from eidolon.sources.base import Tool
from eidolon.sources.inputs import EmailInput

HIBP_PASTE_URL = "https://haveibeenpwned.com/api/v3/pasteaccount/{email}"

_RECENT_DAYS = 90


def _is_recent(date_str: str) -> bool:
    if not date_str:
        return False
    try:
        dt = datetime.fromisoformat(date_str.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - dt).days <= _RECENT_DAYS
    except Exception:
        return False


def _paste_url(source: str, paste_id: str) -> str:
    sources = {
        "Pastebin": f"https://pastebin.com/{paste_id}",
        "Pastie": f"http://pastie.org/pastes/{paste_id}",
        "Slexy": f"https://slexy.org/view/{paste_id}",
        "Snipplr": f"https://snipplr.com/view/{paste_id}",
        "Ghostbin": f"https://ghostbin.co/paste/{paste_id}",
    }
    return sources.get(source, paste_id if paste_id.startswith("http") else "")


class PasteEntry(BaseModel):
    source: str = ""
    paste_id: str = ""
    url: str = ""
    date: str = ""
    #: the email addresses in the paste; it can have passwords or not
    email_count: int = 0


class PasteOutput(BaseModel):
    recent_paste_count: int = 0
    pastes: list[PasteEntry] = []


class Paste(Tool[EmailInput, PasteOutput]):
    name = "paste"
    output_schema = PasteOutput
    vendor = "haveibeenpwned.com"
    requires = ["HIBP_API_KEY"]

    def to_findings(self, out: PasteOutput) -> list[Finding]:
        findings: list[Finding] = []
        for p in out.pastes:
            findings.append(
                PasteFinding(
                    dedup_key=f"paste:{p.url or f'{p.source}/{p.paste_id}'}",
                    title=f"Paste on {p.source}" if p.source else "Paste",
                    severity=Severity.LOW,
                    confidence=Confidence.CONFIRMED,
                    paste_id=p.paste_id,
                    url=p.url,
                    date=p.date,
                    email_count=p.email_count,
                )
            )
        return findings

    def run_summary(self, out: PasteOutput) -> str:
        if not out.pastes:
            return ""
        return (
            f"{len(out.pastes)} pastes -- "
            f"{out.recent_paste_count} posted within 90 days"
        )

    def _run(self, inp: EmailInput, log: structlog.stdlib.BoundLogger) -> PasteOutput:
        email = inp.email
        headers = {"hibp-api-key": config.get("HIBP_API_KEY")}

        with client() as http:
            resp = http.get(HIBP_PASTE_URL.format(email=quote(email)), headers=headers)

        if resp.status_code == 404:
            return PasteOutput()

        resp.raise_for_status()
        raw_pastes = resp.json() or []

        entries: list[PasteEntry] = []
        recent_count = 0
        for item in raw_pastes:
            source = item.get("Source", "")
            paste_id = item.get("Id", "")
            date_str = item.get("Date") or ""
            date_short = date_str[:10] if date_str else ""
            if _is_recent(date_str):
                recent_count += 1
            entries.append(
                PasteEntry(
                    source=source,
                    paste_id=paste_id,
                    url=_paste_url(source, paste_id),
                    date=date_short,
                    email_count=item.get("EmailCount") or 0,
                )
            )

        log.info("ok", pastes=len(entries), recent=recent_count)
        return PasteOutput(recent_paste_count=recent_count, pastes=entries)
