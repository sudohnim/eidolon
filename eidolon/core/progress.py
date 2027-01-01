"""What the running scan of each person does now, for a client that waits for it."""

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


def _of(person: str) -> Progress:
    empty: Progress = {"stage": "start", "sources_done": 0, "sources_running": []}
    return _SCANS.setdefault(person, empty)


def stage(person: str, name: str) -> None:
    with _LOCK:
        _of(person)["stage"] = name


def started(person: str, source: str) -> None:
    with _LOCK:
        scan = _of(person)
        scan["sources_running"] = sorted([*scan["sources_running"], source])


def finished(person: str, source: str) -> None:
    with _LOCK:
        scan = _of(person)
        scan["sources_done"] += 1
        # a source can run a second time, for another username
        scan["sources_running"].remove(source)


def get(person: str) -> Progress:
    with _LOCK:
        return deepcopy(_of(person))


def forget(person: str) -> None:
    with _LOCK:
        _SCANS.pop(person, None)
