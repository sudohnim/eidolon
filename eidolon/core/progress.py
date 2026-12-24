"""What each running scan does now, for a client that waits for it."""

from __future__ import annotations

import threading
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


def started(run_id: str, sources: list[str]) -> None:
    with _LOCK:
        _of(run_id)["sources_running"] = sorted(sources)


def finished(run_id: str, sources: list[str]) -> None:
    with _LOCK:
        scan = _of(run_id)
        scan["sources_done"] += len(sources)
        scan["sources_running"] = [
            s for s in scan["sources_running"] if s not in sources
        ]


def get(run_id: str) -> Progress:
    with _LOCK:
        return _of(run_id).copy()


def forget(run_id: str) -> None:
    with _LOCK:
        _SCANS.pop(run_id, None)
