"""The CVE lookup for a set of hosts, shared by the scope and people scans."""

from __future__ import annotations

import logging
from collections import defaultdict

from eidolon.core.findings import ExposedHost, Finding, Vulnerability
from eidolon.core.state import SourceResult
from eidolon.sources.base import collect
from eidolon.sources.cve_org import CveOrg, CveOrgInput
from eidolon.sources.nvd import Nvd, NvdInput, cpe_parts, product_label

logger = logging.getLogger(__name__)


def skipped(name: str, detail: str) -> SourceResult:
    return SourceResult(name=name, status="skipped", detail=detail)


def _on_hosts(sr: SourceResult, ips_of: dict[str, list[str]]) -> list[Finding]:
    """Write on each vulnerability the hosts that have it."""
    for f in sr.findings:
        if isinstance(f, Vulnerability):
            f.hosts = ips_of[f.product or f.cve_id]
    return list(sr.findings)


def look_up_cves(
    hosts: list[ExposedHost], limit: int | None = None
) -> tuple[dict[str, SourceResult], list[Finding]]:
    """The possible CVEs of the products on ``hosts``, at most ``limit`` products."""
    results: dict[str, SourceResult] = {}
    findings: list[Finding] = []
    cpes = {c: product_label(c) for h in hosts for c in h.cpes if cpe_parts(c)[2]}
    ips_of: dict[str, list[str]] = defaultdict(list)
    for host in hosts:
        for cpe in host.cpes:
            ips_of[product_label(cpe)].append(host.ip)

    for n, (cpe, label) in enumerate(sorted(cpes.items()), 1):
        name = f"NVD {label}"
        if limit and n > limit:
            detail = f"not checked - the limit is {limit} products in one scan"
            results[name] = skipped(name, detail)
            continue
        logger.info("NVD lookup %d of %d", n, len(cpes))
        results[name] = collect(Nvd(), NvdInput(cpe=cpe))
        findings += _on_hosts(results[name], ips_of)

    known = {
        (ip, f.cve_id)
        for f in findings
        if isinstance(f, Vulnerability)
        for ip in f.hosts
    }
    for host in hosts:
        for cve_id in host.vulns:
            if (host.ip, cve_id) not in known:
                ips_of[cve_id].append(host.ip)
    rest = sorted({c for h in hosts for c in h.vulns if c in ips_of})
    if rest:
        results["CVE.org"] = collect(CveOrg(), CveOrgInput(cve_ids=rest))
        findings += _on_hosts(results["CVE.org"], ips_of)
    return results, findings
