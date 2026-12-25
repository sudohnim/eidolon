"""Scope scan: the hosts in a scope file.

Shodan gives the open ports and the product versions, then NVD and CVE.org give
the CVEs of those versions. Only the tools that the scope file lists in
``active`` send traffic to a host.
"""

from __future__ import annotations

import ipaddress
import logging
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from eidolon.core.authorization import Authorization
from eidolon.core.egress import resolve_policy
from eidolon.core.findings import Confidence, ExposedHost, Finding, Vulnerability
from eidolon.core.scope import Scope
from eidolon.core.state import InputClassification, ScanState, Selector, SourceResult
from eidolon.pipeline.cves import look_up_cves, skipped
from eidolon.pipeline.graph import monitoring_node, report_node
from eidolon.sources.base import Tool, collect
from eidolon.sources.nikto import Nikto, NiktoInput, site_url
from eidolon.sources.nmap import Nmap, NmapInput
from eidolon.sources.openvas import OpenVas, OpenVasInput
from eidolon.sources.shodan import Shodan, ShodanInput

logger = logging.getLogger(__name__)

MAX_SITES = 20


def _probe(tool: Tool, inp: Any) -> SourceResult:
    """Run a tool that sends traffic to the hosts."""
    if resolve_policy(tool.name).proxy:
        return skipped(tool.name, "not checked - this tool cannot use the proxy")
    logger.info("%s: started, this can take many minutes", tool.name)
    return collect(tool, inp)


def _join_hosts(findings: list[Finding]) -> list[Finding]:
    """One finding per host, with what every source saw on it."""
    hosts: dict[str, ExposedHost] = {}
    rest: list[Finding] = []
    for f in findings:
        if not isinstance(f, ExposedHost):
            rest.append(f)
        elif f.ip not in hosts:
            hosts[f.ip] = f
        else:
            first = hosts[f.ip]
            first.ports = sorted({*first.ports, *f.ports})
            first.cpes = list(dict.fromkeys(first.cpes + f.cpes))
            first.sources = [*first.sources, *f.sources]
            first.services += f.services
            first.web_ports |= f.web_ports
    return [*hosts.values(), *rest]


def _scan_sites(
    scope: Scope, targets: dict[str, list[str]], hosts: list[ExposedHost]
) -> dict[str, SourceResult]:
    """Run Nikto on every web server that Nmap found."""
    sites: dict[str, NiktoInput] = {}
    for host in hosts:
        for port, tls in host.web_ports.items():
            for name in targets[host.ip] or [""]:
                by_name = bool(name) and tls and scope.permits(name, targets)
                url = site_url(name or host.ip, port, tls)
                sites.setdefault(
                    f"Nikto {url}",
                    NiktoInput(
                        ip=host.ip, port=port, tls=tls, name=name, by_name=by_name
                    ),
                )
    labels = list(sites)
    detail = f"not checked - the limit is {MAX_SITES} sites in one scan"
    results = {label: skipped(label, detail) for label in labels[MAX_SITES:]}
    with ThreadPoolExecutor(4) as pool:
        run = pool.map(lambda s: _probe(Nikto(), sites[s]), labels[:MAX_SITES])
        return results | dict(zip(labels, run))


def active_scan(
    scope: Scope, targets: dict[str, list[str]], findings: list[Finding]
) -> tuple[dict[str, SourceResult], list[Finding]]:
    """Run the active tools of the scope file, and add what they see to
    ``findings``."""
    results: dict[str, SourceResult] = {}
    if "nmap" in scope.active:
        for label, v6 in (("Nmap", False), ("Nmap IPv6", True)):
            ips = [ip for ip in targets if (":" in ip) == v6]
            if ips:
                inp = NmapInput(
                    ips=ips, spoof_ip=scope.spoof_ip, interface=scope.interface
                )
                results[label] = _probe(Nmap(), inp)

    if "openvas" in scope.active and targets:
        results["OpenVAS"] = _probe(OpenVas(), OpenVasInput(ips=list(targets)))

    seen = [f for sr in results.values() for f in sr.findings]
    findings = _join_hosts([*findings, *seen])
    if "nikto" in scope.active:
        hosts = [f for f in findings if isinstance(f, ExposedHost)]
        sites = _scan_sites(scope, targets, hosts)
        results |= sites or {"Nikto": skipped("Nikto", "Nmap found no web server")}
        findings += [f for sr in sites.values() for f in sr.findings]
    return results, findings


def scan_hosts(scope: Scope, authorization: Authorization, run_id: str) -> ScanState:
    targets, unresolved = scope.targets()
    results = {
        f"DNS {name}": skipped(f"DNS {name}", "the host name has no address")
        for name in unresolved
    }
    public = []
    for ip in targets:
        if ipaddress.ip_address(ip).is_global:
            public.append(ip)
        else:
            detail = "a private address, so Shodan cannot see it"
            results[f"Shodan {ip}"] = skipped(f"Shodan {ip}", detail)

    with ThreadPoolExecutor(4) as pool:
        lookups = pool.map(lambda ip: collect(Shodan(), ShodanInput(ip=ip)), public)
        results |= {f"Shodan {ip}": sr for ip, sr in zip(public, lookups)}

    passive = [f for sr in results.values() for f in sr.findings]
    active_results, findings = active_scan(scope, targets, passive)
    results |= active_results
    hosts = [f for f in findings if isinstance(f, ExposedHost)]
    cve_results, cves = look_up_cves(hosts)
    results |= cve_results
    findings += cves

    exploited = sorted(
        (f for f in findings if isinstance(f, Vulnerability) and f.exploited),
        key=lambda f: -(f.cvss or 0),
    )
    state = ScanState(
        raw_input=", ".join(scope.hosts),
        run_id=run_id,
        authorization=authorization,
        classifications=[
            InputClassification(type="scope", value=scope.name, raw=scope.name)
        ],
        selectors=[
            Selector(
                kind="ip",
                value=ip,
                derivation=", ".join(names),
                confidence=Confidence.CONFIRMED,
            )
            for ip, names in targets.items()
        ],
        findings=findings,
        results=results,
        analysis_result={
            "top_risks": [
                f"{f.title} on {', '.join(f.hosts)}: attackers use this flaw now. "
                "Confirm the version, then update."
                for f in exploited
            ]
        },
    )
    return report_node(monitoring_node(state))
