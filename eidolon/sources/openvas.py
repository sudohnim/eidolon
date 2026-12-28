"""OpenVAS: a vulnerability scan of the hosts in a scope file.

It talks to the Greenbone Community Edition through the socket of its manager
(GMP). It sends traffic to the hosts, so only a scope file can turn it on.
"""

from __future__ import annotations

import socket
import time
import xml.etree.ElementTree as ET
from typing import Any
from xml.sax.saxutils import escape

import structlog
from pydantic import BaseModel

from eidolon import config
from eidolon.core.cancel import Cancelled, check
from eidolon.core.findings import Finding, HostIssue, Severity
from eidolon.sources.base import SourceLocked, Tool

# Fixed IDs in every Greenbone installation
FULL_AND_FAST = "daba56c8-73ec-11df-a475-002264764cea"
OPENVAS_SCANNER = "08b69003-5fc2-4037-a479-93b440211c73"
ALL_TCP_PORTS = "33d0cd82-57c6-11e1-8ed1-406186ea4fc5"

POLL_SECONDS = 20
MAX_HOURS = 8
#: with more hosts than this, OpenVAS skips the ones that do not answer a probe
MAX_SCAN_ALL = 16
#: the manager never returns more results than this
MAX_RESULTS = 1000


class OpenVasInput(BaseModel):
    ips: list[str]


class OpenVasIssue(BaseModel):
    ip: str
    port: str = ""
    name: str = ""
    cvss: float = 0
    cve_ids: list[str] = []
    solution: str = ""


class OpenVasOutput(BaseModel):
    issues: list[OpenVasIssue] = []


class Gmp:
    """One session with the Greenbone manager."""

    def __init__(self, path: str) -> None:
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.settimeout(300)
        self._sock.connect(path)

    def __enter__(self) -> Gmp:
        return self

    def __exit__(self, *exc: object) -> None:
        self._sock.close()

    def ask(self, command: str) -> ET.Element:
        self._sock.sendall(command.encode())
        parser: Any = ET.XMLPullParser(["start", "end"])
        depth = 0
        while chunk := self._sock.recv(65536):
            parser.feed(chunk)
            if hasattr(parser, "flush"):  # new in Python 3.11.9 and 3.12.3
                parser.flush()  # Expat can hold back a tag that came in pieces
            for event, element in parser.read_events():
                depth += 1 if event == "start" else -1
                if depth == 0:
                    return self._checked(element)
        raise RuntimeError("OpenVAS closed the connection")

    @staticmethod
    def _checked(reply: Any) -> ET.Element:
        if not reply.get("status", "").startswith("2"):
            if reply.tag == "authenticate_response":
                raise SourceLocked({"GVM_PASSWORD": "rejected"})
            reason = reply.get("status_text") or "no reason given"
            if "find config" in reason:
                reason = "the feed is not loaded yet, try again in an hour"
            raise RuntimeError(f"OpenVAS: {reason}")
        return reply


def _severity(cvss: float) -> Severity:
    bands = [(9, Severity.CRITICAL), (7, Severity.HIGH), (4, Severity.MEDIUM)]
    return next((s for low, s in bands if cvss >= low), Severity.LOW)


def parse(report: ET.Element) -> list[OpenVasIssue]:
    return [
        OpenVasIssue(
            ip=(r.findtext("host") or "").strip(),
            port=r.findtext("port") or "",
            name=r.findtext("name") or r.findtext("nvt/name") or "",
            cvss=float(r.findtext("severity") or 0),
            cve_ids=[x.get("id", "") for x in r.iterfind("nvt/refs/ref[@type='cve']")],
            solution=" ".join((r.findtext("nvt/solution") or "").split()),
        )
        for r in report.iterfind(".//results/result")
    ]


class OpenVas(Tool[OpenVasInput, OpenVasOutput]):
    name = "openvas"
    output_schema = OpenVasOutput
    requires = ["GVM_PASSWORD"]

    def to_findings(self, out: OpenVasOutput) -> list[Finding]:
        return [
            HostIssue(
                dedup_key=f"openvas:{i.ip}:{i.port}:{i.name}",
                title=i.name,
                severity=_severity(i.cvss),
                ip=i.ip,
                port=i.port,
                location=i.port,
                cvss=i.cvss,
                cve_ids=i.cve_ids,
                solution=i.solution,
            )
            for i in out.issues
        ]

    def run_summary(self, out: OpenVasOutput) -> str:
        return f"{len(out.issues)} possible issues"

    def _run(
        self, inp: OpenVasInput, log: structlog.stdlib.BoundLogger
    ) -> OpenVasOutput:
        path = config.get("GVM_SOCKET")
        try:
            gmp = Gmp(path)
        except OSError as exc:
            raise RuntimeError(f"no connection to OpenVAS at {path}") from exc
        with gmp:
            user, password = config.get("GVM_USERNAME"), config.get("GVM_PASSWORD")
            gmp.ask(
                "<authenticate><credentials>"
                f"<username>{escape(user)}</username>"
                f"<password>{escape(password)}</password>"
                "</credentials></authenticate>"
            )
            name = f"eidolon {time.time_ns()}"
            alive = "Consider Alive" if len(inp.ips) <= MAX_SCAN_ALL else ""
            target = gmp.ask(
                f"<create_target><name>{name}</name><hosts>{','.join(inp.ips)}</hosts>"
                f"<alive_tests>{alive or 'Scan Config Default'}</alive_tests>"
                f'<port_list id="{ALL_TCP_PORTS}"/></create_target>'
            ).get("id")
            try:
                issues = self._scan(gmp, name, target)
            finally:
                gmp.ask(f'<delete_target target_id="{target}" ultimate="1"/>')
        if len(issues) >= MAX_RESULTS:
            self.incomplete = f"shows only the first {MAX_RESULTS} issues"
        log.info("ok", issues=len(issues))
        return OpenVasOutput(issues=issues)

    def _scan(self, gmp: Gmp, name: str, target: str | None) -> list[OpenVasIssue]:
        task = gmp.ask(
            f'<create_task><name>{name}</name><config id="{FULL_AND_FAST}"/>'
            f'<target id="{target}"/><scanner id="{OPENVAS_SCANNER}"/></create_task>'
        ).get("id")
        try:
            report = gmp.ask(f'<start_task task_id="{task}"/>').findtext("report_id")
            deadline = time.monotonic() + MAX_HOURS * 3600
            status = ""
            while status not in ("Done", "Stopped", "Interrupted"):
                if time.monotonic() > deadline:
                    gmp.ask(f'<stop_task task_id="{task}"/>')
                    self.incomplete = f"stopped after {MAX_HOURS} hours"
                    break
                try:
                    check()
                except Cancelled:
                    gmp.ask(f'<stop_task task_id="{task}"/>')
                    raise
                time.sleep(POLL_SECONDS)
                reply = gmp.ask(f'<get_tasks task_id="{task}"/>')
                status = reply.findtext("task/status") or ""
            if status in ("Stopped", "Interrupted"):
                self.incomplete = f"the scan was {status.lower()}"
            return parse(
                gmp.ask(
                    f'<get_reports report_id="{report}" details="1" '
                    'ignore_pagination="1" filter="levels=chml min_qod=70 rows=-1"/>'
                )
            )
        finally:
            gmp.ask(f'<delete_task task_id="{task}" ultimate="1"/>')
