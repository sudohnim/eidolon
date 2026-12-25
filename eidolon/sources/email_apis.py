"""Accounts of an email, from sites whose sign-up check still answers.

Free, no key. These checks do not send a message to the address.
"""

from __future__ import annotations

import secrets
from collections.abc import Callable
from contextvars import copy_context
from urllib.parse import quote

import httpx
import structlog

from eidolon.core.findings import Account, Confidence, Finding, Severity
from eidolon.sources._http import client
from eidolon.sources.base import Tool
from eidolon.sources.holehe import HoleheInput, HoleheMatch, HoleheOutput
from eidolon.utils import daemon_future


def _adobe(http: httpx.Client, email: str) -> bool:
    resp = http.post(
        "https://auth.services.adobe.com/signin/v2/users/accounts",
        json={"username": email, "usernameType": "EMAIL"},
        headers={"X-IMS-CLIENTID": "adobedotcom2"},
    )
    return bool(resp.raise_for_status().json())


def _chess(http: httpx.Client, email: str) -> bool:
    resp = http.get(
        "https://www.chess.com/callback/email/available", params={"email": email}
    )
    return {"Email In Use": True, "Email Available": False, "Invalid Email": False}[
        resp.json()["reason"]
    ]


def _firefox(http: httpx.Client, email: str) -> bool:
    resp = http.post(
        "https://api.accounts.firefox.com/v1/account/status",
        json={"email": email},
        headers={"Accept": "application/json"},
    )
    return resp.raise_for_status().json()["exists"]


def _spotify(http: httpx.Client, email: str) -> bool:
    resp = http.get(
        "https://spclient.wg.spotify.com/signup/public/v1/account",
        params={"validate": 1, "email": email},
    )
    return {1: False, 20: True}[resp.raise_for_status().json()["status"]]


def _wordpress(http: httpx.Client, email: str) -> bool:
    resp = http.get(
        "https://public-api.wordpress.com/rest/v1.1/users/"
        f"{quote(email, safe='')}/auth-options"
    )
    error = resp.json().get("error")
    # this error means: the account exists and wants its username
    if resp.status_code == 200 or error == "email_login_not_allowed":
        return True
    if error == "unknown_user":
        return False
    raise ValueError(f"HTTP {resp.status_code}")


#: the platform names of Maigret, so that one account is one finding
SITES: dict[str, Callable[[httpx.Client, str], bool]] = {
    "Adobe": _adobe,
    "Chess": _chess,
    "Firefox": _firefox,
    "Spotify": _spotify,
    "WordPress": _wordpress,
}


def _has_account(site: str, email: str) -> bool:
    with client(timeout=httpx.Timeout(10.0)) as http:
        if not SITES[site](http, email):
            return False
        # a site that also knows a random address says yes to everything
        nobody = f"zq{secrets.token_hex(8)}@{email.rpartition('@')[2]}"
        if SITES[site](http, nobody):
            raise ValueError("the site says yes to every address")
    return True


class EmailApis(Tool[HoleheInput, HoleheOutput]):
    name = "email_apis"
    input_schema = HoleheInput
    output_schema = HoleheOutput
    timeout_s = 45
    #: one API per site
    vendor = ""

    def _input_value(self, inp: HoleheInput) -> str:
        return inp.email

    def to_findings(self, out: HoleheOutput) -> list[Finding]:
        return [
            Account(
                dedup_key=f"account:{m.platform.lower()}",
                title=m.platform,
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                platform=m.platform,
                active=True,
            )
            for m in out.platforms_found
        ]

    def run_summary(self, out: HoleheOutput) -> str:
        return f"{out.found_count} accounts found on {len(SITES)} sites"

    def _run(self, inp: HoleheInput, log: structlog.stdlib.BoundLogger) -> HoleheOutput:
        futures = {
            site: daemon_future(copy_context().run, _has_account, site, inp.email)
            for site in SITES
        }
        self._settle(futures.values())
        found, failed = [], []
        for site, future in futures.items():
            try:
                if future.result(timeout=0):
                    found.append(HoleheMatch(platform=site, exists=True))
            except Exception as e:
                log.warning("site failed", site=site, error=type(e).__name__)
                failed.append(site)
        if len(failed) == len(SITES):
            raise RuntimeError("no site answered")
        if failed:
            self.incomplete = f"no answer from {', '.join(failed)}"
        log.info("ok", found=len(found))
        return HoleheOutput(
            email=inp.email,
            platforms_checked=len(SITES) - len(failed),
            platforms_found=found,
            found_count=len(found),
        )
