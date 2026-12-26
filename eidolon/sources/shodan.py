import logging

import httpx
import structlog
from pydantic import BaseModel

from eidolon import config
from eidolon.core.findings import ExposedHost, Finding, Severity
from eidolon.sources._http import client
from eidolon.sources.base import SourceLocked, Tool


class ShodanInput(BaseModel):
    ip: str


class ShodanHostResult(BaseModel):
    ip: str
    ports: list[int] = []
    hostnames: list[str] = []
    org: str = ""
    country: str = ""
    vulns: list[str] = []
    cpes: list[str] = []


class ShodanOutput(BaseModel):
    hosts: list[ShodanHostResult] = []


logger = logging.getLogger(__name__)

INTERNETDB_URL = "https://internetdb.shodan.io/{ip}"
API_URL = "https://api.shodan.io/shodan/host/{ip}"


def _query_internetdb(ip: str) -> dict | None:
    """Query the free Shodan InternetDB API (no key required).

    Returns parsed JSON dict on success, None if IP not found. Raises on failure.
    """
    url = INTERNETDB_URL.format(ip=ip)
    with client(
        timeout=httpx.Timeout(connect=5.0, read=30.0, write=30.0, pool=10.0)
    ) as http:
        resp = http.get(url)
    if resp.status_code == 404:
        logger.info("shodan: IP %s not found in InternetDB", ip)
        return None
    resp.raise_for_status()
    return resp.json()


def _query_shodan_api(ip: str, api_key: str) -> dict | None:
    """The owner and the ports of a host. The free answer is enough without it."""
    try:
        with client() as http:
            resp = http.get(API_URL.format(ip=ip), params={"key": api_key})
        if resp.status_code in (401, 403):
            raise SourceLocked({"SHODAN_API_KEY": "rejected"})
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        return resp.json()
    except httpx.HTTPError as exc:
        logger.warning("shodan: no answer from the API: %s", config.scrub(str(exc)))
        return None


def _build_host_result(ip: str, shodan_data: dict | None) -> ShodanHostResult | None:
    """Combine InternetDB with the Shodan API data for a single IP."""
    internetdb_data = _query_internetdb(ip)

    if internetdb_data is None and shodan_data is None:
        return None

    ports: list[int] = []
    hostnames: list[str] = []
    vulns: list[str] = []
    cpes: list[str] = []
    org = ""
    country = ""

    if internetdb_data:
        ports = internetdb_data.get("ports", [])
        hostnames = internetdb_data.get("hostnames", [])
        vulns = internetdb_data.get("vulns", [])
        cpes = internetdb_data.get("cpes", [])

    if shodan_data:
        org = shodan_data.get("org", "")
        country = shodan_data.get("country_name", "")
        api_ports = shodan_data.get("ports", [])
        api_hostnames = shodan_data.get("hostnames", [])
        api_vulns = list((shodan_data.get("vulns") or {}).keys())
        ports = sorted(set(ports) | set(api_ports))
        hostnames = list(dict.fromkeys(hostnames + api_hostnames))
        vulns = list(dict.fromkeys(vulns + api_vulns))

    return ShodanHostResult(
        ip=ip,
        ports=ports,
        hostnames=hostnames,
        org=org,
        country=country,
        vulns=vulns,
        cpes=cpes,
    )


class Shodan(Tool[ShodanInput, ShodanOutput]):
    name = "shodan"
    input_type = "org"
    input_schema = ShodanInput
    output_schema = ShodanOutput
    vendor = "internetdb.shodan.io"

    def _input_value(self, inp: ShodanInput) -> str:
        return inp.ip

    def to_findings(self, out: ShodanOutput) -> list[Finding]:
        findings: list[Finding] = []
        for h in out.hosts:
            if not h.ip:
                continue
            findings.append(
                ExposedHost(
                    dedup_key=f"host:{h.ip}",
                    title=f"Exposed host {h.ip}",
                    severity=(
                        Severity.HIGH
                        if h.vulns
                        else Severity.MEDIUM if h.ports else Severity.INFO
                    ),
                    ip=h.ip,
                    ports=list(h.ports),
                    hostnames=list(h.hostnames),
                    vulns=list(h.vulns),
                    cpes=list(h.cpes),
                    org=h.org,
                    country=h.country,
                )
            )
        return findings

    def run_summary(self, out: ShodanOutput) -> str:
        if not out.hosts:
            return "no record of this host"
        return f"{sum(len(h.ports) for h in out.hosts)} open ports"

    def _run(self, inp: ShodanInput, log: structlog.stdlib.BoundLogger) -> ShodanOutput:
        api_data = None
        try:
            api_key = config.get("SHODAN_API_KEY")
            if not api_key:
                raise SourceLocked({"SHODAN_API_KEY": "missing"})
            api_data = _query_shodan_api(inp.ip, api_key)
        except SourceLocked as exc:
            self.locked_keys.update(exc.keys)
        host = _build_host_result(inp.ip, api_data)
        return ShodanOutput(hosts=[host] if host else [])
