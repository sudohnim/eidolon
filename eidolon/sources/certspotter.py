"""Cert Spotter: the valid certificates of a domain, with every name on them.

Free without a key, for 10 requests an hour. crt.sh often does not answer, and
does not show the other names on a certificate.
"""

from __future__ import annotations

import structlog
from pydantic import BaseModel

from eidolon.core.findings import Finding, Severity
from eidolon.sources._http import client
from eidolon.sources.base import Tool
from eidolon.sources.domains import registrable

URL = "https://api.certspotter.com/v1/issuances"
MAX_PAGES = 3


class CertSpotterInput(BaseModel):
    domain: str


class CertSpotterOutput(BaseModel):
    cert_count: int = 0
    #: name under the domain -> the last expiry date
    names: dict[str, str] = {}
    #: another domain -> the number of certificates that cover both main domains
    shared: dict[str, int] = {}


class CertSpotter(Tool[CertSpotterInput, CertSpotterOutput]):
    name = "certspotter"
    input_schema = CertSpotterInput
    output_schema = CertSpotterOutput
    input_type = "domain"
    vendor = "api.certspotter.com"

    def _input_value(self, inp: CertSpotterInput) -> str:
        return inp.domain

    def to_findings(self, out: CertSpotterOutput) -> list[Finding]:
        return [
            Finding(
                kind="subdomain",
                dedup_key=f"subdomain:{name}",
                title=name,
                severity=Severity.INFO,
                payload={"last_expiry": expiry},
            )
            for name, expiry in out.names.items()
        ] + [
            Finding(
                kind="related_domain",
                dedup_key=f"related_domain:{domain}",
                title=domain,
                severity=Severity.INFO,
                payload={"certificates": count},
            )
            for domain, count in out.shared.items()
        ]

    def run_summary(self, out: CertSpotterOutput) -> str:
        return f"{len(out.names)} names / {out.cert_count} valid certificates"

    def _run(
        self, inp: CertSpotterInput, log: structlog.stdlib.BoundLogger
    ) -> CertSpotterOutput:
        domain = inp.domain.lower()
        out = CertSpotterOutput()
        after = ""
        with client() as http:
            for page in range(MAX_PAGES + 1):
                if page == MAX_PAGES:
                    self.incomplete = f"read the first {out.cert_count} certificates"
                    break
                params = {
                    "domain": domain,
                    "include_subdomains": "true",
                    "expand": "dns_names",
                    **({"after": after} if after else {}),
                }
                resp = http.get(URL, params=params)
                resp.raise_for_status()
                certs = resp.json()
                if not certs:
                    break
                for cert in certs:
                    self._add(out, domain, cert)
                after = certs[-1]["id"]
        log.info("ok", cert_count=out.cert_count, name_count=len(out.names))
        return out

    @staticmethod
    def _add(out: CertSpotterOutput, domain: str, cert: dict) -> None:
        out.cert_count += 1
        others = set()
        for name in map(str.lower, cert["dns_names"]):
            if name == domain or name.endswith(f".{domain}"):
                out.names[name] = max(out.names.get(name, ""), cert["not_after"])
            else:
                others.add(name.removeprefix("*."))
        # lists.other.org next to lists.example.com shows a customer, not an owner
        if not {domain, f"*.{domain}"} & set(map(str.lower, cert["dns_names"])):
            return
        for other in {name for name in others if name == registrable(name)}:
            out.shared[other] = out.shared.get(other, 0) + 1
