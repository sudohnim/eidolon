"""PGP - names and other emails on the public keys of an email. Free, no key.

Anyone can upload a key with any name, so each fact is only POSSIBLE.
"""

import re

import structlog
from pydantic import BaseModel

from eidolon.core.findings import Confidence, Finding, Severity
from eidolon.sources._http import client
from eidolon.sources.base import Tool

KEYSERVER_URL = "https://keyserver.ubuntu.com/pks/lookup"


class PgpInput(BaseModel):
    email: str


class PgpOutput(BaseModel):
    key_count: int = 0
    names: list[str] = []
    emails: list[str] = []


class Pgp(Tool[PgpInput, PgpOutput]):
    name = "pgp"
    input_schema = PgpInput
    output_schema = PgpOutput
    timeout_s = 45
    vendor = "keyserver.ubuntu.com"

    def to_findings(self, out: PgpOutput) -> list[Finding]:
        facts = [("HUMAN_NAME", n) for n in out.names]
        facts += [("EMAILADDR", e) for e in out.emails]
        return [
            Finding(
                kind="footprint_element",
                dedup_key=f"pgp:{value}",
                title=value,
                severity=Severity.INFO,
                confidence=Confidence.POSSIBLE,
                payload={"element_type": etype, "value": value},
            )
            for etype, value in facts
        ]

    def run_summary(self, out: PgpOutput) -> str:
        return f"{out.key_count} public keys"

    def _run(self, inp: PgpInput, log: structlog.stdlib.BoundLogger) -> PgpOutput:
        email = inp.email.lower()
        params = {"op": "index", "options": "json", "exact": "on", "search": email}
        with client() as http:
            resp = http.get(KEYSERVER_URL, params=params)
        if resp.status_code == 404:
            return PgpOutput()
        resp.raise_for_status()

        keys, names, emails = 0, [], []
        for key in resp.json():
            found = [
                re.match(r"([^<(]*).*?<([^>]+)>", u.get("keywords") or "")
                for u in key.get("userIDs") or []
            ]
            ids = [(m[1].strip(), m[2].strip().lower()) for m in found if m]
            if email not in [e for _, e in ids]:
                continue
            keys += 1
            names += [n for n, _ in ids if n]
            emails += [e for _, e in ids if e != email]
        log.info("ok", keys=keys)
        # five of each: spam keys can carry any number of names
        return PgpOutput(
            key_count=keys,
            names=list(dict.fromkeys(names))[:5],
            emails=list(dict.fromkeys(emails))[:5],
        )
