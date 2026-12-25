"""What each running scan does now, for a client that waits for it."""

from __future__ import annotations

import threading
from copy import deepcopy
from typing import TypedDict


class Progress(TypedDict):
    stage: str
    sources_done: int
    sources_running: list[str]


_LOCK = threading.Lock()
_SCANS: dict[str, Progress] = {}


def _of(run_id: str) -> Progress:
    empty: Progress = {"stage": "start", "sources_done": 0, "sources_running": []}
    return _SCANS.setdefault(run_id, empty)


def stage(run_id: str, name: str) -> None:
    with _LOCK:
        _of(run_id)["stage"] = name


def started(run_id: str, source: str) -> None:
    with _LOCK:
        scan = _of(run_id)
        scan["sources_running"] = sorted([*scan["sources_running"], source])


def finished(run_id: str, source: str) -> None:
    with _LOCK:
        scan = _of(run_id)
        scan["sources_done"] += 1
        # a source can run a second time, for another username
        scan["sources_running"].remove(source)


def get(run_id: str) -> Progress:
    with _LOCK:
        return deepcopy(_of(run_id))


def forget(run_id: str) -> None:
    with _LOCK:
        _SCANS.pop(run_id, None)
