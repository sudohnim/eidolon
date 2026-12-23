"""Nikto: known problems of one web server in a scope file.

It sends thousands of requests, so only a scope file can turn it on.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

import structlog
from pydantic import BaseModel

from eidolon.core.findings import Finding, HostIssue, Severity
from eidolon.sources.base import Tool

MAX_TIME = "15m"


class NiktoInput(BaseModel):
    ip: str
    port: int
    tls: bool = False
    #: the site to ask for, when the server has more than one
    name: str = ""
    #: connect by name, which a TLS server needs to select the site
    by_name: bool = False


class NiktoItem(BaseModel):
    id: str = ""
    method: str = ""
    url: str = ""
    msg: str = ""
    references: str = ""


class NiktoOutput(BaseModel):
    ip: str = ""
    port: int = 0
    site: str = ""
    items: list[NiktoItem] = []


def site_url(name: str, port: int, tls: bool) -> str:
    host = f"[{name}]" if ":" in name else name
    return f"{'https' if tls else 'http'}://{host}:{port}"


class Nikto(Tool[NiktoInput, NiktoOutput]):
    name = "nikto"
    input_type = "org"
    input_schema = NiktoInput
    output_schema = NiktoOutput

    def available(self) -> bool:
        return shutil.which("nikto") is not None

    def skip_reason(self) -> str:
        return "not checked - Nikto is not installed (the Docker image has it)"

    def _input_value(self, inp: NiktoInput) -> str:
        return inp.ip

    def to_findings(self, out: NiktoOutput) -> list[Finding]:
        return [
            HostIssue(
                dedup_key=f"nikto:{out.site}:{i.id}:{i.method}:{i.url}:{i.msg}",
                title=i.msg,
                severity=Severity.LOW,
                ip=out.ip,
                port=str(out.port),
                location=f"{out.site}{i.url}",
                references=i.references.split(),
            )
            for i in out.items
        ]

    def run_summary(self, out: NiktoOutput) -> str:
        return f"{len(out.items)} possible issues"

    def _run(self, inp: NiktoInput, log: structlog.stdlib.BoundLogger) -> NiktoOutput:
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "report.json"
            command = ["nikto", "-host", inp.name if inp.by_name else inp.ip]
            command += ["-port", str(inp.port), "-ssl" if inp.tls else "-nossl"]
            command += ["-ipv6" if ":" in inp.ip else "-ipv4"]
            if inp.name and not inp.by_name:
                command += ["-vhost", inp.name]
            # x06: every test except file upload and denial of service
            command += ["-Tuning", "x06", "-maxtime", MAX_TIME, "-nocheck"]
            # a strict TLS server refuses about 200 of the 8000 requests
            command += ["-Option", "FAILURES=1000", "-ask", "no", "-nointeractive"]
            command += ["-Format", "json", "-output", str(report)]
            proc = subprocess.run(
                command,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=20 * 60,
            )
            hosts = json.loads(report.read_text()) if report.exists() else []
        items = [
            NiktoItem.model_validate(i) for h in hosts for i in h.pop("vulnerabilities")
        ]
        if proc.returncode or not hosts or any(i.id == "FAIL" for i in items):
            raise RuntimeError("Nikto did not finish")
        if "Scan terminated" in proc.stdout:
            self.incomplete = "Nikto stopped early, at its time or error limit"
        log.info("ok", items=len(items))
        site = site_url(inp.name or inp.ip, inp.port, inp.tls)
        return NiktoOutput(ip=inp.ip, port=inp.port, site=site, items=items)
