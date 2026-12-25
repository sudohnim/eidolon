"""Leaked data of the staff of a company, by email domain.

Hudson Rock: POST https://api.hudsonrock.com/json/v3/search-by-domain
HIBP: GET https://haveibeenpwned.com/api/v3/breacheddomain/{domain}
HIBP answers only for a domain that the owner of the key proved to control.
The passwords that Hudson Rock sends are not kept.
"""

from __future__ import annotations

from typing import Any, ClassVar
from urllib.parse import urlsplit

import httpx
import structlog
from pydantic import BaseModel

from eidolon import config
from eidolon.core.findings import Confidence, Finding, Severity, StaffLeak
from eidolon.sources._http import client
from eidolon.sources.base import Tool

HUDSON_ROCK_URL = "https://api.hudsonrock.com/json/v3/search-by-domain"
HIBP_URL = "https://haveibeenpwned.com/api/v3/breacheddomain/"
#: one page has 20 computers
MAX_PAGES = 25


class StaffLoginsInput(BaseModel):
    domains: list[str]


class StolenLogin(BaseModel):
    login: str
    computer_name: str = ""
    malware_family: str = ""
    date_compromised: str = ""
    #: the hosts that the login is for
    sites: list[str] = []


class StaffLoginsOutput(BaseModel):
    logins: list[StolenLogin] = []


def _site(credential: dict[str, Any]) -> str:
    try:
        host = urlsplit(str(credential.get("url") or "")).hostname
    except ValueError:
        host = None
    return (host or str(credential.get("domain") or "")).lower()


class StaffLogins(Tool[StaffLoginsInput, StaffLoginsOutput]):
    name = "staff_logins"
    requires: ClassVar[list[str]] = ["HUDSONROCK_API_KEY"]
    input_schema = StaffLoginsInput
    output_schema = StaffLoginsOutput
    input_type = "domain"
    vendor = "api.hudsonrock.com"

    def _input_value(self, inp: StaffLoginsInput) -> str:
        return ", ".join(inp.domains)

    def to_findings(self, out: StaffLoginsOutput) -> list[Finding]:
        return [
            StaffLeak(
                dedup_key=f"staff:{x.login}:{x.computer_name}:{x.date_compromised}",
                title=f"Malware stole the logins of {x.login}",
                severity=Severity.CRITICAL,
                confidence=Confidence.CONFIRMED,
                login=x.login,
                computer_name=x.computer_name,
                malware_family=x.malware_family,
                date=x.date_compromised,
                sites=x.sites,
            )
            for x in out.logins
        ]

    def run_summary(self, out: StaffLoginsOutput) -> str:
        return f"{len({x.login for x in out.logins})} staff with stolen logins"

    def _run(
        self, inp: StaffLoginsInput, log: structlog.stdlib.BoundLogger
    ) -> StaffLoginsOutput:
        found: dict[tuple[str, str, str], StolenLogin] = {}
        body: dict[str, Any] = {"domains": inp.domains, "types": ["employees"]}
        headers = {"api-key": config.get("HUDSONROCK_API_KEY")}
        with client(timeout=httpx.Timeout(90.0, connect=5.0)) as http:
            for _ in range(MAX_PAGES):
                resp = http.post(HUDSON_ROCK_URL, json=body, headers=headers)
                resp.raise_for_status()
                page = resp.json()
                for computer in page.get("data") or []:
                    self._add(found, computer)
                body["cursor"] = page.get("nextCursor")
                if not body["cursor"]:
                    break
            else:
                self.incomplete = f"read the first {MAX_PAGES} pages"
        log.info("ok", login_count=len(found))
        return StaffLoginsOutput(logins=list(found.values()))

    @staticmethod
    def _add(
        found: dict[tuple[str, str, str], StolenLogin], computer: dict[str, Any]
    ) -> None:
        name = str(computer.get("computer_name") or "")
        day = str(computer.get("date_compromised") or "")[:10]
        for credential in computer.get("credentials") or []:
            login = str(credential.get("username") or "").strip().lower()
            if credential.get("type") != "employee" or not login:
                continue
            stolen = found.setdefault(
                (login, name, day),
                StolenLogin(
                    login=login,
                    computer_name=name,
                    malware_family=str(computer.get("stealer_family") or ""),
                    date_compromised=day,
                ),
            )
            if (site := _site(credential)) and site not in stolen.sites:
                stolen.sites.append(site)


class StaffBreachesInput(BaseModel):
    domain: str


class StaffBreachesOutput(BaseModel):
    #: email -> the names of the breaches
    breaches: dict[str, list[str]] = {}


class StaffBreaches(Tool[StaffBreachesInput, StaffBreachesOutput]):
    name = "staff_breaches"
    requires: ClassVar[list[str]] = ["HIBP_API_KEY"]
    input_schema = StaffBreachesInput
    output_schema = StaffBreachesOutput
    input_type = "domain"
    vendor = "haveibeenpwned.com"

    def _input_value(self, inp: StaffBreachesInput) -> str:
        return inp.domain

    def to_findings(self, out: StaffBreachesOutput) -> list[Finding]:
        return [
            StaffLeak(
                dedup_key=f"staff:{email}:{breach}",
                title=f"{email} is in the {breach} breach",
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                login=email,
                breach=breach,
            )
            for email, names in out.breaches.items()
            for breach in names
        ]

    def run_summary(self, out: StaffBreachesOutput) -> str:
        return f"{len(out.breaches)} staff in breaches"

    def _run(
        self, inp: StaffBreachesInput, log: structlog.stdlib.BoundLogger
    ) -> StaffBreachesOutput:
        headers = {"hibp-api-key": config.get("HIBP_API_KEY")}
        with client() as http:
            resp = http.get(HIBP_URL + inp.domain, headers=headers)
        if resp.status_code == 404:
            return StaffBreachesOutput()
        if resp.status_code == 403:
            raise RuntimeError(
                f"HIBP has no proof that you control {inp.domain}: add the domain at "
                "https://haveibeenpwned.com/DomainSearch"
            )
        resp.raise_for_status()
        found = {
            f"{alias}@{inp.domain}".lower(): names
            for alias, names in resp.json().items()
        }
        log.info("ok", staff_count=len(found))
        return StaffBreachesOutput(breaches=found)
