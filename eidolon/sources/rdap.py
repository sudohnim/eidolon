"""RDAP: the network that an IP address is in, and who registered it. Free."""

from __future__ import annotations

import structlog
from pydantic import BaseModel

from eidolon.core.findings import Finding, Severity
from eidolon.sources._http import client
from eidolon.sources.base import Tool
from eidolon.sources.inputs import IpInput


class RdapOutput(BaseModel):
    ip: str = ""
    networks: list[str] = []
    name: str = ""
    owner: str = ""


def _owner(entities: list[dict]) -> str:
    """The name of the registrant, for example "Example LLC"."""
    for entity in entities:
        if "registrant" in entity.get("roles", []):
            for field in entity.get("vcardArray", [None, []])[1]:
                if field[0] == "fn":
                    return str(field[3])
    return ""


class Rdap(Tool[IpInput, RdapOutput]):
    name = "rdap"
    output_schema = RdapOutput
    input_type = "org"
    vendor = "rdap.org"

    def to_findings(self, out: RdapOutput) -> list[Finding]:
        return [
            Finding(
                kind="network",
                dedup_key=f"network:{out.ip}",
                title=out.owner or out.name,
                severity=Severity.INFO,
                payload=out.model_dump(),
            )
        ]

    def run_summary(self, out: RdapOutput) -> str:
        return f"{', '.join(out.networks)} {out.owner or out.name}".strip()

    def _run(self, inp: IpInput, log: structlog.stdlib.BoundLogger) -> RdapOutput:
        # rdap.org sends the request on to the register of the region
        with client(follow_redirects=True) as http:
            resp = http.get(f"https://rdap.org/ip/{inp.ip}")
        resp.raise_for_status()
        data = resp.json()
        blocks = data.get("cidr0_cidrs") or []
        log.info("ok")
        return RdapOutput(
            ip=inp.ip,
            networks=[
                f"{b.get('v4prefix') or b.get('v6prefix')}/{b['length']}"
                for b in blocks
            ],
            name=data.get("name") or "",
            owner=_owner(data.get("entities") or []),
        )
