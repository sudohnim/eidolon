"""Nikto: the command that runs and the report file that it reads."""

import json
import subprocess
from pathlib import Path

import pytest

from eidolon.sources import nikto
from eidolon.sources.base import collect
from eidolon.sources.nikto import Nikto, NiktoInput

ITEM = {"id": "001675", "method": "GET", "url": "/x", "msg": "A.", "references": "r"}


@pytest.fixture
def run(monkeypatch):
    monkeypatch.setenv("TEST_MODE", "false")
    monkeypatch.setattr(nikto.shutil, "which", lambda name: name)

    def _run(items=(ITEM,), stdout="", **inp):
        calls = []

        def fake(command, **kwargs):
            calls.append(command)
            if items is not None:
                body = [{"host": "h", "vulnerabilities": list(items)}]
                path = command[command.index("-output") + 1]
                Path(path).write_text(json.dumps(body))
            return subprocess.CompletedProcess(command, 0, stdout=stdout, stderr="")

        monkeypatch.setattr(nikto.subprocess, "run", fake)
        inp = NiktoInput(**{"ip": "192.0.2.1", "port": 443, "tls": True, **inp})
        return collect(Nikto(), inp), " ".join(calls[0])

    return _run


def test_it_reads_the_issues_and_leaves_out_harmful_tests(run):
    sr, command = run()
    (issue,) = sr.findings
    assert (issue.location, issue.title) == ("https://192.0.2.1:443/x", "A.")
    assert "-Tuning x06" in command and "-nocheck" in command


def test_a_named_site_uses_the_name_or_a_host_header(run):
    assert "-host www.example.com" in run(name="www.example.com", by_name=True)[1]
    _, command = run(name="www.example.com")
    assert "-host 192.0.2.1" in command and "-vhost www.example.com" in command


@pytest.mark.parametrize("items", [None, ({**ITEM, "id": "FAIL"},)])
def test_a_server_that_did_not_answer_is_an_error(run, items):
    assert run(items)[0].status == "error"


def test_a_run_that_stopped_early_is_incomplete(run):
    sr, _ = run(stdout="+ Scan terminated: 20 errors and 5 items reported")
    assert sr.detail.startswith("INCOMPLETE: Nikto stopped early")
