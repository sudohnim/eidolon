"""Weak points that are not a CVE: open services, certificates and DNS names."""

from __future__ import annotations

import re
from datetime import datetime, timezone

from eidolon.core.findings import ExposedHost, HostIssue, Severity
from eidolon.sources.domains import registrable

_DATABASE = "Let only your own servers connect to it, not the internet."
_REMOTE = "Close the port, and use a VPN for remote access."
_ADMIN = "Let only your own network or a VPN open the admin page."

#: port -> (what usually uses it, severity, what to do)
RISKY_PORTS: dict[int, tuple[str, Severity, str]] = {
    21: ("FTP, which sends passwords as plain text", Severity.MEDIUM, "Use SFTP."),
    23: ("Telnet, which sends passwords as plain text", Severity.HIGH, "Use SSH."),
    135: ("Windows remote calls", Severity.HIGH, _REMOTE),
    139: ("Windows file sharing", Severity.HIGH, _REMOTE),
    445: ("Windows file sharing", Severity.HIGH, _REMOTE),
    873: ("rsync file copies", Severity.MEDIUM, _REMOTE),
    1433: ("a Microsoft SQL Server database", Severity.HIGH, _DATABASE),
    1521: ("an Oracle database", Severity.HIGH, _DATABASE),
    2049: ("NFS file sharing", Severity.HIGH, _REMOTE),
    2083: ("a cPanel admin page", Severity.MEDIUM, _ADMIN),
    2087: ("a cPanel server admin page", Severity.MEDIUM, _ADMIN),
    2375: ("Docker control without a password", Severity.CRITICAL, _DATABASE),
    3306: ("a MySQL database", Severity.HIGH, _DATABASE),
    3389: ("Windows remote desktop", Severity.HIGH, _REMOTE),
    5432: ("a PostgreSQL database", Severity.HIGH, _DATABASE),
    5601: ("a Kibana admin page", Severity.MEDIUM, _ADMIN),
    5900: ("VNC remote desktop", Severity.HIGH, _REMOTE),
    5984: ("a CouchDB database", Severity.HIGH, _DATABASE),
    5985: ("Windows remote management", Severity.HIGH, _REMOTE),
    6379: ("a Redis database", Severity.HIGH, _DATABASE),
    8006: ("a Proxmox admin page", Severity.MEDIUM, _ADMIN),
    9200: ("an Elasticsearch database", Severity.HIGH, _DATABASE),
    10000: ("a Webmin admin page", Severity.MEDIUM, _ADMIN),
    11211: ("a Memcached store", Severity.HIGH, _DATABASE),
    27017: ("a MongoDB database", Severity.HIGH, _DATABASE),
}


def _check(host: ExposedHost, port: int) -> str:
    """What an active scan says about a port that Shodan saw some days ago."""
    if "nmap" not in host.sources:
        return f"port {port}, seen by Shodan"
    if any(s.startswith(f"{port}/") for s in host.services):
        return f"port {port}, confirmed by Nmap"
    return f"port {port}, Nmap did not find it open now"


def open_services(hosts: list[ExposedHost]) -> list[HostIssue]:
    return [
        HostIssue(
            dedup_key=f"exposure:{host.ip}:{port}",
            title=f"Port {port} is open to the internet. It is usually {what}",
            severity=severity,
            confidence=host.confidence,
            sources=list(host.sources),
            ip=host.ip,
            port=str(port),
            location=_check(host, port),
            solution=fix,
        )
        for host in hosts
        for port in host.ports
        if port in RISKY_PORTS
        for what, severity, fix in [RISKY_PORTS[port]]
    ]


def dangling_names(names: dict[str, str], owned: set[str]) -> list[HostIssue]:
    """``names``: a name of the company -> the missing name that it points to."""
    return [
        HostIssue(
            dedup_key=f"takeover:{name}",
            title=f"This name points to {target}, which does not exist. A stranger who "
            "can register it controls your name",
            severity=Severity.HIGH,
            sources=["dns"],
            ip=name,
            location="the DNS record of the name",
            solution="Delete the DNS record, or register the missing name again.",
        )
        for name, target in names.items()
        if registrable(target) not in owned
    ]


def forged_email(dmarc: dict[str, str | None]) -> list[HostIssue]:
    """Domains without a rule that makes a mailbox refuse forged email."""
    issues = []
    for domain, rule in dmarc.items():
        policy = re.search(r"\bp\s*=\s*(\w+)", rule or "")
        if rule is None or (policy and policy[1].lower() != "none"):
            continue
        why = "its DMARC rule only watches" if rule else "it has no DMARC rule"
        issues.append(
            HostIssue(
                dedup_key=f"forged_email:{domain}",
                title=f"A stranger can send email as this domain, because {why}",
                severity=Severity.MEDIUM,
                sources=["dns"],
                ip=domain,
                location="the DMARC record of the domain",
                solution="Set a DMARC record with p=quarantine or p=reject.",
            )
        )
    return issues


def expired_certificates(
    live: set[str], last_expiry: dict[str, str], valid: set[str]
) -> list[HostIssue]:
    """Names that are in use, and whose last certificate is no longer valid."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    return [
        HostIssue(
            dedup_key=f"certificate:{name}",
            title=f"The last public certificate for this name ended on {expiry[:10]}",
            severity=Severity.MEDIUM,
            sources=["crtsh", "certspotter"],
            ip=name,
            location="the public certificate logs",
            solution="Renew the certificate, or delete the name if you do not use it.",
        )
        for name, expiry in sorted(last_expiry.items())
        if name in live
        and expiry < now
        and not {name, f"*.{name.partition('.')[2]}"} & valid
    ]
