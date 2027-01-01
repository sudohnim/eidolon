"""The scans that run in the background: start them, and ask for their status.

A scan takes longer than an MCP client waits for an answer. The jobs are in the memory
of this process: when the server stops, a scan that still runs is lost. A finished
scan is on the disk.
"""

from __future__ import annotations

import threading
from typing import Literal, NamedTuple

from eidolon import config
from eidolon.app.runner import scan_person
from eidolon.core import progress
from eidolon.core.authorization import Authorization


class Job(NamedTuple):
    status: Literal["waiting", "running", "done", "error"]
    error: str = ""


#: person -> their last scan in this process
JOBS: dict[str, Job] = {}
_LOCK = threading.Lock()
#: at most 3 scans run, and the others wait
_SLOTS = threading.Semaphore(3)


def start(people: list[str], authorization: Authorization) -> None:
    """Scan these people, each one on a background thread."""
    with _LOCK:
        for person in people:
            if JOBS.get(person, Job("done")).status in ("waiting", "running"):
                raise ValueError("a scan of this person is already running")
        JOBS.update(dict.fromkeys(people, Job("waiting")))
    for person in people:
        given = (person, authorization)
        threading.Thread(target=_scan, args=given, daemon=True).start()


def _scan(person: str, authorization: Authorization) -> None:
    with _SLOTS:
        JOBS[person] = Job("running")
        try:
            scan_person(person, authorization)
            JOBS[person] = Job("done")
        except Exception as exc:  # never let the thread die silently
            JOBS[person] = Job("error", config.scrub(str(exc)))
        progress.forget(person)
