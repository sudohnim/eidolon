"""Nmap: the command that runs and the output that it reads."""

import subprocess

import pytest

from eidolon.sources import nmap
from eidolon.sources.base import collect
from eidolon.sources.nmap import Nmap, NmapInput

XML = """<?xml version="1.0"?>
<!DOCTYPE nmaprun>
<nmaprun>
<host><status state="up"/><address addr="192.0.2.1" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="443"><state state="open"/>
<service name="http" product="nginx" version="1.25.3" tunnel="ssl">
<cpe>cpe:/a:igor_sysoev:nginx:1.25.3</cpe></service></port>
<port protocol="tcp" portid="22"><state state="filtered"/></port>
</ports></host>
<host timedout="true"><status state="up"/><address addr="192.0.2.2"/></host>
<host><status state="down"/><address addr="192.0.2.3"/></host>
<runstats><finished exit="success"/></runstats>
</nmaprun>"""


@pytest.fixture
def run(monkeypatch):
    monkeypatch.setenv("TEST_MODE", "false")
    monkeypatch.setattr(nmap.shutil, "which", lambda name: name)

    def _run(ips, xml=XML, code=0):
        calls = []

        def fake(command, **kwargs):
            calls.append((command, kwargs["input"]))
            return subprocess.CompletedProcess(command, code, stdout=xml, stderr="")

        monkeypatch.setattr(nmap.subprocess, "run", fake)
        return collect(Nmap(), NmapInput(ips=ips)), calls[0]

    return _run


def test_it_reads_open_ports_and_names_the_unfinished_hosts(run):
    sr, (command, stdin) = run(["192.0.2.1", "192.0.2.2", "192.0.2.3"])
    (host,) = sr.findings
    assert host.services == ["443/tcp http over TLS nginx 1.25.3"]
    assert host.cpes == ["cpe:/a:igor_sysoev:nginx:1.25.3"]
    assert sr.detail == "INCOMPLETE: no result in time for 192.0.2.2"
    assert stdin.split() == ["192.0.2.1", "192.0.2.2", "192.0.2.3"]
    assert "-Pn" in command and "-6" not in command


def test_ipv6_and_large_scopes_change_the_command(run):
    _, (command, _) = run([f"2001:db8::{n}" for n in range(1, 20)])
    assert "-6" in command and "-Pn" not in command


@pytest.mark.parametrize("bad", [{"code": 1}, {"xml": "<nmaprun></nmaprun>"}])
def test_a_run_that_did_not_finish_is_an_error(run, bad):
    assert run(["192.0.2.1"], **bad)[0].status == "error"


def test_a_missing_nmap_is_skipped(monkeypatch):
    monkeypatch.setenv("TEST_MODE", "false")
    monkeypatch.setattr(nmap.shutil, "which", lambda name: None)
    sr = collect(Nmap(), NmapInput(ips=["192.0.2.1"]))
    assert (sr.status, "not installed" in sr.detail) == ("skipped", True)
