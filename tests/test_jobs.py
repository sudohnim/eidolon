"""The scans that run in the background."""

import time

from eidolon.app import jobs
from eidolon.core.authorization import Authorization
from eidolon.core.request import ScanRequest
from eidolon.mcp import server

AUTH = Authorization(operator="op", reason="test")
JANE = ScanRequest(email="jane@example.com")


def end_of(job_id):
    for _ in range(200):
        status = server.scan_status(job_id)
        if status["status"] != "running":
            return status
        time.sleep(0.05)
    raise AssertionError("it still runs")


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
