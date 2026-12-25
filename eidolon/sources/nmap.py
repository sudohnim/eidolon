"""Nmap: the open ports, services and versions of hosts in a scope file.

It sends traffic to the hosts, so only a scope file can turn it on.
"""

from __future__ import annotations

import shutil
import subprocess
import xml.etree.ElementTree as ET

import structlog
from pydantic import BaseModel

from eidolon.core.findings import ExposedHost, Finding, Severity
from eidolon.sources.base import Tool

#: with more hosts than this, Nmap skips the ones that do not answer a probe
MAX_SCAN_ALL = 16


class NmapInput(BaseModel):
    #: all IPv4 or all IPv6
    ips: list[str]
    #: forge this source address (red-team/IDS testing); reads no ports back
    spoof_ip: str | None = None
    #: the interface that a spoofed scan sends from
    interface: str | None = None


class NmapService(BaseModel):
    port: int
    protocol: str = "tcp"
    name: str = ""
    tls: bool = False
    product: str = ""
    version: str = ""
    cpes: list[str] = []

    def label(self) -> str:
        name = f"{self.name} over TLS" if self.tls else self.name
        parts = [f"{self.port}/{self.protocol}", name, self.product, self.version]
        return " ".join(filter(None, parts))


class NmapHost(BaseModel):
    ip: str
    services: list[NmapService] = []


class NmapOutput(BaseModel):
    hosts: list[NmapHost] = []
    #: hosts that Nmap did not finish
    timed_out: list[str] = []


def parse(xml: str) -> NmapOutput:
    out = NmapOutput()
    root = ET.fromstring(xml)
    finished = root.find("runstats/finished")
    if finished is None or finished.get("exit") != "success":
        raise RuntimeError("Nmap did not finish")
    for host in root.iter("host"):
        address = host.find("address")
        status = host.find("status")
        if address is None or status is None or status.get("state") != "up":
            continue
        ip = address.get("addr", "")
        if host.get("timedout") == "true":
            out.timed_out.append(ip)
            continue
        found = NmapHost(ip=ip)
        for port in host.iter("port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            service = port.find("service")
            info = {} if service is None else service.attrib
            found.services.append(
                NmapService(
                    port=int(port.get("portid", 0)),
                    protocol=port.get("protocol", "tcp"),
                    name=info.get("name", ""),
                    tls=info.get("tunnel") == "ssl",
                    product=info.get("product", ""),
                    version=info.get("version", ""),
                    cpes=[c.text for c in port.iter("cpe") if c.text],
                )
            )
        out.hosts.append(found)
    return out


class Nmap(Tool[NmapInput, NmapOutput]):
    name = "nmap"
    input_type = "org"
    input_schema = NmapInput
    output_schema = NmapOutput

    def available(self) -> bool:
        return shutil.which("nmap") is not None

    def skip_reason(self) -> str:
        return "not checked - Nmap is not installed (the Docker image has it)"

    def _input_value(self, inp: NmapInput) -> str:
        return ", ".join(inp.ips)

    def to_findings(self, out: NmapOutput) -> list[Finding]:
        return [
            ExposedHost(
                dedup_key=f"host:{h.ip}",
                title=f"Exposed host {h.ip}",
                severity=Severity.MEDIUM if h.services else Severity.INFO,
                selector=h.ip,
                ip=h.ip,
                ports=[s.port for s in h.services],
                services=[s.label() for s in h.services],
                web_ports={
                    s.port: s.tls or s.name == "https"
                    for s in h.services
                    if s.name.startswith("http")
                },
                cpes=sorted({c for s in h.services for c in s.cpes}),
            )
            for h in out.hosts
        ]

    def run_summary(self, out: NmapOutput) -> str:
        ports = sum(len(h.services) for h in out.hosts)
        return f"open ports: {ports}, hosts: {len(out.hosts)}"

    def _run(self, inp: NmapInput, log: structlog.stdlib.BoundLogger) -> NmapOutput:
        if inp.spoof_ip:
            command = [
                "nmap",
                "-sS",
                "-S",
                inp.spoof_ip,
                "-Pn",
                "-sV",
                "-n",
                "-oX",
                "-",
            ]
            if inp.interface:
                command += ["-e", inp.interface]
        else:
            command = ["nmap", "--unprivileged", "-sT", "-sV", "-n", "-oX", "-"]
        # -T4 and few retries: a filtered host else runs past the host timeout
        command += ["-T4", "--max-retries", "2", "--host-timeout", "15m", "-iL", "-"]
        if ":" in inp.ips[0]:
            command.append("-6")
        if not inp.spoof_ip and len(inp.ips) <= MAX_SCAN_ALL:
            command.append("-Pn")
        proc = subprocess.run(
            command,
            input="\n".join(inp.ips),
            capture_output=True,
            text=True,
            timeout=4 * 3600,
        )
        if proc.returncode:
            raise RuntimeError(f"Nmap exited with code {proc.returncode}")
        out = parse(proc.stdout)
        if out.timed_out:
            self.incomplete = f"no result in time for {', '.join(out.timed_out)}"
        if inp.spoof_ip:
            self.incomplete = (
                f"scanned as {inp.spoof_ip}; replies go to that address, so open "
                "ports cannot be read from here"
            )
        log.info("ok", hosts=len(out.hosts))
        return out
