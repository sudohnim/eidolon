"""Gravatar - the public profile behind an email. Free, no key.

The profile can show a name, a location and verified links to other accounts.
"""

import hashlib

import structlog
from pydantic import BaseModel

from eidolon.core.findings import Account, Confidence, Finding, Severity
from eidolon.sources._http import client
from eidolon.sources.base import Tool

GRAVATAR_URL = "https://gravatar.com/{digest}.json"


class GravatarInput(BaseModel):
    email: str


class LinkedAccount(BaseModel):
    name: str = ""
    username: str = ""
    url: str = ""


class GravatarOutput(BaseModel):
    url: str = ""
    #: only the fields that the profile shows
    profile: dict[str, str] = {}
    accounts: list[LinkedAccount] = []


class Gravatar(Tool[GravatarInput, GravatarOutput]):
    name = "gravatar"
    input_schema = GravatarInput
    output_schema = GravatarOutput
    timeout_s = 45
    vendor = "gravatar.com"

    def to_findings(self, out: GravatarOutput) -> list[Finding]:
        """The Gravatar account and each account that its owner linked to it."""
        if not out.url:
            return []
        own = LinkedAccount(name="Gravatar", url=out.url)
        findings: list[Finding] = [
            Account(
                dedup_key=f"account:{a.name.lower()}",
                title=a.name,
                severity=Severity.LOW,
                confidence=Confidence.CONFIRMED,
                platform=a.name,
                url=a.url,
                active=True,
                payload={
                    "profile": out.profile if a is own else {"username": a.username}
                },
            )
            for a in [own, *out.accounts]
        ]
        if name := out.profile.get("fullname"):
            findings.append(
                Finding(
                    kind="footprint_element",
                    dedup_key=f"gravatar:{name}",
                    title=name,
                    confidence=Confidence.CONFIRMED,
                    payload={"element_type": "HUMAN_NAME", "value": name},
                )
            )
        return findings

    def run_summary(self, out: GravatarOutput) -> str:
        if not out.url:
            return "no profile"
        return f"profile with {len(out.accounts)} linked accounts"

    def _run(
        self, inp: GravatarInput, log: structlog.stdlib.BoundLogger
    ) -> GravatarOutput:
        digest = hashlib.sha256(inp.email.strip().lower().encode()).hexdigest()
        with client(follow_redirects=True) as http:
            resp = http.get(GRAVATAR_URL.format(digest=digest))
        if resp.status_code == 404:
            return GravatarOutput()
        resp.raise_for_status()
        entry = resp.json()["entry"][0]
        fields = {
            "username": entry.get("preferredUsername"),
            "fullname": entry.get("displayName"),
            "location": entry.get("currentLocation"),
            "job": entry.get("job_title"),
            "company": entry.get("company"),
            "bio": entry.get("aboutMe"),
            "image": entry.get("thumbnailUrl"),
            "website": " ".join(u.get("value", "") for u in entry.get("urls") or []),
        }
        log.info("ok")
        return GravatarOutput(
            url=entry.get("profileUrl") or "",
            profile={k: str(v) for k, v in fields.items() if v},
            accounts=[
                LinkedAccount(
                    name=a.get("name") or a.get("shortname") or "",
                    username=a.get("username") or "",
                    url=a.get("url") or "",
                )
                for a in entry.get("accounts") or []
                if a.get("verified")
            ],
        )
