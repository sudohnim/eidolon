"""In-process scan job registry — fire-and-forget + poll.

Mirrors the MCP "Tasks" pattern (SEP-1686): start a scan, get a scan_id back
immediately, poll for status. A scan takes many minutes, far longer than any MCP
client will hold a tool call open, so scan_target must return at once.

MVP scope: jobs live in this process's memory and run on a daemon thread. If the
MCP server stops, in-flight scans die — acceptable for a local stdio server.
Durable jobs (survive restart) need the Postgres/state layer + a worker; that's
the documented upgrade path.

At most MAX_RUNNING scans and batches run at the same time.
"""

from __future__ import annotations

import threading
import uuid
from copy import deepcopy
from functools import partial
from typing import Any, Callable, Literal, TypedDict, cast

from eidolon import config
from eidolon.core import progress
from eidolon.core.authorization import Authorization
from eidolon.core.runner import (
    ScanResult,
    build_raw_input,
    normalize_domain,
    normalize_fact,
    result_of,
    run_company_scan,
    run_scan,
    run_scope_scan,
    verify_scan,
)
from eidolon.core.scope import Scope
from eidolon.core.state import ScanState

JobStatus = Literal["running", "done", "error"]


class Job(TypedDict):
    scan_id: str
    status: JobStatus
    result: dict | None  # ScanResult.model_dump() when done
    error: str | None  # message when status == "error"


class BatchScan(TypedDict):
    target: str
    status: Literal["waiting", "running", "done", "error"]
    scan_id: str
    result: ScanResult | None
    error: str


class BatchJob(TypedDict):
    batch_id: str
    status: JobStatus
    scans: list[BatchScan]  # in the order of the targets
    error: str | None


_JOBS: dict[str, Job] = {}
_BATCHES: dict[str, BatchJob] = {}
_LOCK = threading.Lock()
MAX_RUNNING = 3


def _busy_error() -> dict | None:
    """Why no scan can start now, or None. Call it with the lock."""
    running = [
        *(j["scan_id"] for j in _JOBS.values() if j["status"] == "running"),
        *(b["batch_id"] for b in _BATCHES.values() if b["status"] == "running"),
    ]
    if len(running) < MAX_RUNNING:
        return None
    return {
        "error": f"{len(running)} scans are already running ({', '.join(running)}). "
        "Poll scan_status until one finishes."
    }


def start_scan(
    *,
    email: str | None = None,
    phone: str | None = None,
    name: str | None = None,
    city: str | None = None,
    state: str | None = None,
    zip_code: str | None = None,
    orgs: list[str] | None = None,
    username: str | None = None,
    mine: list[str] | None = None,
    not_mine: list[str] | None = None,
    employers: list[str] | None = None,
    schools: list[str] | None = None,
    past_places: list[str] | None = None,
    middle_name: str | None = None,
    birth_year: int | str | None = None,
    hide: list[str] | None = None,
    start_from: list[str] | None = None,
    authorization: Authorization | None = None,
) -> dict:
    target: dict[str, Any] = {
        "email": email,
        "phone": phone,
        "name": name,
        "city": city,
        "state": state,
        "zip_code": zip_code,
        "orgs": orgs,
        "username": username,
        "mine": mine,
        "not_mine": not_mine,
        "employers": employers,
        "schools": schools,
        "past_places": past_places,
        "middle_name": middle_name,
        "birth_year": birth_year,
        "hide": hide,
        "start_from": start_from,
    }
    try:
        build_raw_input(**target)
    except ValueError as exc:
        return {"status": "error", "error": str(exc)}
    return _start(partial(run_scan, **target, authorization=authorization))


def start_verify(scan_id: str, authorization: Authorization) -> dict:
    return _start(partial(verify_scan, scan_id, authorization=authorization))


def start_scope_scan(scope: Scope, authorization: Authorization) -> dict:
    return _start(partial(run_scope_scan, scope, authorization))


def start_company_scan(
    company: str,
    domains: list[str],
    not_mine: list[str] | None,
    authorization: Authorization,
    scope: Scope | None = None,
) -> dict:
    try:
        for domain in [*domains, *(not_mine or [])]:
            normalize_domain(domain)
        normalize_fact(company)
    except ValueError as exc:
        return {"status": "error", "error": str(exc)}
    return _start(
        partial(
            run_company_scan,
            company,
            domains,
            not_mine,
            authorization=authorization,
            scope=scope,
        )
    )


def _start(scan: Callable[..., ScanResult]) -> dict:
    """Kick off a scan on a background thread. Returns immediately with the
    scan_id, or an error dict if too many scans are already running."""
    with _LOCK:
        if busy := _busy_error():
            return busy
        scan_id = uuid.uuid4().hex[:8]
        _JOBS[scan_id] = {
            "scan_id": scan_id,
            "status": "running",
            "result": None,
            "error": None,
        }

    def _work() -> None:
        try:
            result = scan(run_id=scan_id)
            with _LOCK:
                _JOBS[scan_id]["status"] = "done"
                _JOBS[scan_id]["result"] = result.model_dump()
        except Exception as exc:  # never let the thread die silently
            with _LOCK:
                _JOBS[scan_id]["status"] = "error"
                _JOBS[scan_id]["error"] = str(exc)
        progress.forget(scan_id)

    threading.Thread(target=_work, daemon=True, name=f"scan-{scan_id}").start()
    return {"scan_id": scan_id, "status": "running"}


def start_batch(
    targets: list[dict[str, str]],
    max_concurrency: int = 3,
    *,
    authorization: Authorization | None = None,
) -> dict:
    """Kick off a batch of targets on a background thread (SCALE.1 + TASKING.2).

    Returns immediately with a ``batch_id`` — poll ``get_batch`` / MCP
    ``scan_status`` for the progress of each target. ``authorization`` covers
    the whole batch.
    """
    from eidolon.core import batch

    try:
        batch.check_targets(targets)
    except ValueError as exc:
        return {"status": "error", "error": str(exc)}

    def _change(
        number: int, run_id: str, outcome: ScanState | Exception | None
    ) -> None:
        result = result_of(outcome) if isinstance(outcome, ScanState) else None
        with _LOCK:
            scan = _BATCHES[batch_id]["scans"][number]
            scan["scan_id"], scan["result"] = run_id, result
            scan["status"] = "done" if result else "running"
            if isinstance(outcome, Exception):
                scan["status"], scan["error"] = "error", config.scrub(str(outcome))
        if outcome is not None:
            progress.forget(run_id)

    with _LOCK:
        if busy := _busy_error():
            return busy
        batch_id = uuid.uuid4().hex[:8]
        _BATCHES[batch_id] = {
            "batch_id": batch_id,
            "status": "running",
            "scans": [
                {
                    "target": batch.label(target),
                    "status": "waiting",
                    "scan_id": "",
                    "result": None,
                    "error": "",
                }
                for target in targets
            ],
            "error": None,
        }

    def _work() -> None:
        try:
            batch.run_batch(targets, max_concurrency, authorization, _change)
            with _LOCK:
                _BATCHES[batch_id]["status"] = "done"
        except Exception as exc:  # never let the thread die silently
            with _LOCK:
                _BATCHES[batch_id]["status"] = "error"
                _BATCHES[batch_id]["error"] = config.scrub(str(exc))

    threading.Thread(target=_work, daemon=True, name=f"batch-{batch_id}").start()
    return {"batch_id": batch_id, "status": "running", "total": len(targets)}


def get_job(scan_id: str) -> Job | None:
    """Current state of a scan job, or None if unknown to this process."""
    with _LOCK:
        job = _JOBS.get(scan_id)
        return cast(Job, dict(job)) if job else None  # copy so callers can't mutate


def get_batch(batch_id: str) -> BatchJob | None:
    """Current aggregate state of a batch, or None if unknown to this process."""
    with _LOCK:
        job = _BATCHES.get(batch_id)
        return deepcopy(job) if job else None  # copy so callers can't mutate
