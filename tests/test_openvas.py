"""OpenVAS: the conversation with the Greenbone manager, over a real socket."""

import re
import shutil
import socket
import tempfile
import threading
from unittest.mock import Mock

import pytest

from eidolon.sources import openvas
from eidolon.sources.base import collect
from eidolon.sources.openvas import OpenVas, OpenVasInput

REPORT = """<get_reports_response status="200"><report><report><results>
<result><name>Old TLS</name><host>192.0.2.1<asset asset_id=""/></host>
<port>443/tcp</port><severity>9.8</severity><nvt oid="1"><refs>
<ref type="cve" id="CVE-2020-0001"/><ref type="url" id="https://x"/></refs>
<solution type="Mitigation">Turn off
 TLS 1.0.</solution></nvt></result>
</results></report></report></get_reports_response>"""


class Manager:
    """Answers like gvmd, in small pieces, and records every command."""

    def __init__(self, path):
        self.commands: list[str] = []
        self.states = ["Queued", "Running", "Done"]
        self.auth = 200
        self.server = socket.socket(socket.AF_UNIX)
        self.server.bind(path)
        self.server.listen()
        threading.Thread(target=self.serve, daemon=True).start()

    def reply(self, tag):
        if tag == "authenticate":
            return f'<authenticate_response status="{self.auth}" status_text="x"/>'
        if tag == "start_task":
            return '<r status="202"><report_id>rep</report_id></r>'
        if tag == "get_tasks":
            state = self.states.pop(0)
            return f'<r status="200"><task><status>{state}</status></task></r>'
        return REPORT if tag == "get_reports" else f'<r status="201" id="{tag}-id"/>'

    def serve(self):
        conn, _ = self.server.accept()
        while data := conn.recv(65536).decode():
            tag = re.match(r"<(\w+)", data)[1]
            self.commands.append(data)
            answer = self.reply(tag).encode()
            for n in range(0, len(answer), 50):
                conn.sendall(answer[n : n + 50])


@pytest.fixture
def manager(monkeypatch):
    folder = tempfile.mkdtemp(dir="/tmp")
    monkeypatch.setenv("TEST_MODE", "false")
    monkeypatch.setenv("GVM_PASSWORD", "a<b&c")
    monkeypatch.setenv("GVM_SOCKET", f"{folder}/s")
    monkeypatch.setattr(openvas.time, "sleep", lambda s: None)
    yield Manager(f"{folder}/s")
    shutil.rmtree(folder)


def test_a_reply_ends_wherever_the_socket_cuts_it():
    gmp = openvas.Gmp.__new__(openvas.Gmp)
    answer = REPORT.encode()
    for cut in range(len(answer) - 30, len(answer) - 1):
        pieces = [answer[:cut], answer[cut : cut + 1], answer[cut + 1 :]]
        gmp._sock = Mock(recv=Mock(side_effect=[*pieces, b""]))
        assert gmp.ask("<x/>").tag == "get_reports_response"


def tags(manager):
    return [re.match(r"<(\w+)", c)[1] for c in manager.commands]


def scan():
    return collect(OpenVas(), OpenVasInput(ips=["192.0.2.1"]))


def test_it_scans_reads_the_report_and_cleans_up(manager):
    sr = scan()
    (issue,) = sr.findings
    assert (issue.ip, issue.port, issue.severity.value) == (
        "192.0.2.1",
        "443/tcp",
        "critical",
    )
    assert issue.cve_ids == ["CVE-2020-0001"]
    assert issue.solution == "Turn off TLS 1.0."
    assert "<password>a&lt;b&amp;c</password>" in manager.commands[0]
    assert "<hosts>192.0.2.1</hosts>" in manager.commands[1]
    assert tags(manager)[-2:] == ["delete_task", "delete_target"]


def test_an_interrupted_scan_is_incomplete(manager):
    manager.states = ["Interrupted"]
    assert scan().detail == "INCOMPLETE: the scan was interrupted"


def test_a_wrong_password_is_locked_and_starts_nothing(manager):
    manager.auth = 400
    sr = scan()
    assert (sr.status, sr.locked_keys) == ("skipped", {"GVM_PASSWORD": "rejected"})
    assert tags(manager) == ["authenticate"]


def test_no_manager_is_an_error(monkeypatch, manager):
    monkeypatch.setenv("GVM_SOCKET", "/tmp/no-such-socket")
    sr = scan()
    assert sr.status == "error" and "no connection to OpenVAS" in sr.detail
