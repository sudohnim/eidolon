"""The scans that run in the background."""

import subprocess
import sys
import threading
import time

import pytest

from eidolon.app import jobs
from eidolon.core import cancel, repository
from eidolon.core.authorization import Authorization
from eidolon.core.request import ScanRequest
from eidolon.mcp import server
from eidolon.sources.hibp import Hibp

AUTH = Authorization(operator="op", reason="test")
JANE = ScanRequest(email="jane@example.com")


@pytest.fixture
def slow(monkeypatch):
    """HIBP waits until the test ends."""
    started, release = threading.Event(), threading.Event()

    def run(*_):
        started.set()
        release.wait(10)
        raise RuntimeError("late")

    monkeypatch.setattr(Hibp, "run", run)
    yield started
    release.set()


def end_of(job_id):
    for _ in range(200):
        status = server.scan_status(job_id)
        if status["status"] != "running":
            return status
        time.sleep(0.05)
    raise AssertionError("it still runs")


def test_a_cancelled_scan_stops_and_leaves_no_file(slow):
    scan_id = jobs.start_scan(JANE, AUTH)["scan_id"]
    assert slow.wait(5)
    assert server.cancel_scan(scan_id)["status"] == "cancelling"
    assert end_of(scan_id) == {"scan_id": scan_id, "status": "cancelled"}
    assert repository.list_scans() == []
    with pytest.raises(ValueError, match="no scan .* runs now"):
        server.cancel_scan(scan_id)


def test_a_cancelled_batch_starts_no_other_target(slow):
    batch_id = jobs.start_batch([JANE, JANE], 1, AUTH)["batch_id"]
    assert slow.wait(5)
    server.cancel_scan(batch_id)
    status = end_of(batch_id)
    assert status["status"] == "cancelled"
    assert [s["status"] for s in status["scans"]] == ["cancelled", "cancelled"]


def test_a_cancelled_scan_stops_its_program():
    flag = threading.Event()
    token = cancel.FLAG.set(flag)
    threading.Timer(0.2, flag.set).start()
    begin = time.monotonic()
    try:
        with pytest.raises(cancel.Cancelled):
            sleep = [sys.executable, "-c", "import time; time.sleep(30)"]
            cancel.run_program(sleep, timeout=30)
        flag.clear()
        with pytest.raises(subprocess.TimeoutExpired):
            cancel.run_program(sleep, timeout=0.1)
        echo = [sys.executable, "-c", "print(input())"]
        assert cancel.run_program(echo, timeout=9, input="hi").stdout == "hi\n"
    finally:
        cancel.FLAG.reset(token)
    assert time.monotonic() - begin < 10


def test_old_jobs_leave_the_memory(monkeypatch):
    monkeypatch.setattr(jobs, "MAX_KEPT", 2)
    monkeypatch.setattr(jobs, "_JOBS", {})
    ids = []
    for _ in range(4):
        ids.append(jobs.start_scan(JANE, AUTH)["scan_id"])
        end_of(ids[-1])
    assert list(jobs._JOBS) == ids[1:]
    # the scan is still on the disk
    assert end_of(ids[0])["status"] == "done"
