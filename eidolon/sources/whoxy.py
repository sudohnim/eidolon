"""Whoxy reverse WHOIS tool.

Given an email address, returns all domains that person has ever registered.
This is genuinely person-specific data - reveals business activity, old projects,
and company names not found through breach or social media scanning.

Key signals surfaced:
  - Domains registered to the email (active and expired)
  - Company names from registrant records - pivot to OpenCorporates
  - Physical addresses from WHOIS registrant data - fills physical data gap
  - Expired domains - risk finding (can be re-registered for phishing/impersonation)

API: https://www.whoxy.com/docs/reverse-whois-api/
Auth: ?key= query param
Requires: WHOXY_API_KEY in .env
"""

from collections import Counter
from datetime import datetime, timezone

import httpx
import structlog
from pydantic import BaseModel

from eidolon import config
from eidolon.core.findings import Confidence, Finding, Severity
from eidolon.sources._http import client
from eidolon.sources.base import SourceLocked, Tool
from eidolon.sources.inputs import CompanyInput, EmailInput

_KEY_ERRORS = ("API Key", "Not Active", "Access Blocked", "Zero Account Balance")


class WhoxyDomain(BaseModel):
    domain_name: str = ""
    create_date: str = ""
    expiry_date: str = ""
    registrar_name: str = ""
    registrant_company: str = ""
    registrant_address: str = ""


def _is_active(domain: WhoxyDomain) -> bool | None:
    """None: some registries do not publish the end date."""
    today = datetime.now(timezone.utc).date().isoformat()
    return domain.expiry_date >= today if domain.expiry_date else None


class WhoxyOutput(BaseModel):
    total_results: int = 0
    domains: list[WhoxyDomain] = []


WHOXY_URL = "https://api.whoxy.com/"


class Whoxy(Tool[EmailInput | CompanyInput, WhoxyOutput]):
    name = "whoxy"
    requires = ["WHOXY_API_KEY"]
    output_schema = WhoxyOutput
    vendor = "api.whoxy.com"

    def to_findings(self, out: WhoxyOutput) -> list[Finding]:
        findings: list[Finding] = []
        for d in out.domains:
            if not d.domain_name:
                continue
            active = _is_active(d)
            findings.append(
                Finding(
                    kind="registered_domain",
                    dedup_key=f"domain:{d.domain_name}",
                    title=d.domain_name,
                    severity=Severity.INFO if active is False else Severity.LOW,
                    confidence=Confidence.CONFIRMED,
                    payload={
                        "domain": d.domain_name,
                        "registrar": d.registrar_name,
                        "company": d.registrant_company,
                        "address": d.registrant_address,
                        "create_date": d.create_date,
                        "expiry_date": d.expiry_date,
                        "active": active,
                    },
                )
            )
        return findings

    def run_summary(self, out: WhoxyOutput) -> str:
        if not out.total_results:
            return ""
        states = Counter(map(_is_active, out.domains))
        unknown = f", {states[None]} without an end date" if states[None] else ""
        return (
            f"{out.total_results} domains registered - {states[True]} active, "
            f"{states[False]} expired{unknown}"
        )

    def _run(
        self, inp: EmailInput | CompanyInput, log: structlog.stdlib.BoundLogger
    ) -> WhoxyOutput:
        params = {
            "key": config.get("WHOXY_API_KEY"),
            "reverse": "whois",
            **inp.model_dump(),
        }
        records: list[dict] = []
        total = 0

        with client(
            timeout=httpx.Timeout(connect=5.0, read=30.0, write=30.0, pool=10.0)
        ) as http:
            for _ in range(5):
                resp = http.get(WHOXY_URL, params=params)
                resp.raise_for_status()
                data = resp.json()

                # Whoxy reports every error as HTTP 200 with status 0
                if data.get("status") != 1:
                    reason = str(data.get("status_reason", "unknown error"))
                    if any(s in reason for s in _KEY_ERRORS):
                        raise SourceLocked({"WHOXY_API_KEY": "rejected"})
                    if not records:
                        raise RuntimeError(reason)
                    break

                records += data.get("search_result") or []
                total = max(total, data.get("total_results") or 0)
                if not (after := data.get("search_after")):
                    break
                params["search_after"] = after

        self._note_missing(total, len(records), "domain records")
        # the archive has one record for each version of a domain
        records.sort(key=lambda r: r.get("query_time") or "")
        newest = {r.get("domain_name") or "": r for r in records}
        domains = [_domain(r) for r in newest.values()]
        log.info("ok", total=len(domains))
        return WhoxyOutput(total_results=len(domains), domains=domains)


def _domain(record: dict) -> WhoxyDomain:
    # an account that Whoxy did not verify gets "*****" for personal details
    contact = {
        k: v
        for k, v in (record.get("registrant_contact") or {}).items()
        if v and set(v) != {"*"}
    }
    registrar = record.get("domain_registrar") or {}
    return WhoxyDomain(
        domain_name=record.get("domain_name") or "",
        create_date=record.get("create_date") or "",
        expiry_date=record.get("expiry_date") or "",
        registrar_name=registrar.get("registrar_name") or "",
        registrant_company=contact.get("company_name") or "",
        registrant_address=_format_address(contact),
    )


def _format_address(contact: dict) -> str:
    parts = [
        contact.get("mailing_address", ""),
        contact.get("city_name", ""),
        contact.get("state_name", ""),
        contact.get("zip_code", ""),
        contact.get("country_name", ""),
    ]
    return ", ".join(p for p in parts if p)
