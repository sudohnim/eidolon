"""The scans that run in the background: start one, ask for its status, cancel it.

A scan takes longer than an MCP client waits for an answer, so each start returns an
id at once. The jobs are in the memory of this process: when the server stops, a scan
that still runs is lost. A finished scan is on the disk.
"""

from __future__ import annotations

import threading
import uuid
from copy import deepcopy
from functools import partial
from typing import Callable, Literal, TypedDict, cast

from eidolon import config
from eidolon.core import progress
from eidolon.core.authorization import Authorization
from eidolon.core.batch import run_batch
from eidolon.core.cancel import FLAG, Cancelled, check
from eidolon.core.request import ScanRequest, normalize_domain, normalize_fact
from eidolon.core.runner import (
    ScanResult,
    result_of,
    run_company_scan,
    run_scan,
    run_scope_scan,
    verify_scan,
)
from eidolon.core.scope import Scope
from eidolon.core.state import ScanState

JobStatus = Literal["running", "done", "error", "cancelled"]


class Job(TypedDict):
    scan_id: str
    status: JobStatus
    result: dict | None  # ScanResult.model_dump() when done
    error: str | None  # message when status == "error"


class BatchScan(TypedDict):
    target: str
    status: Literal["waiting", "running", "done", "error", "cancelled"]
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
#: a finished job stays readable until this number of newer ones
MAX_KEPT = 50
_FLAGS: dict[str, threading.Event] = {}


def _run(job_id: str, job: Job | BatchJob, work: Callable[[], None]) -> None:
    """Do the work on a thread of its own, and record how it ends."""
    flag = _FLAGS[job_id] = threading.Event()

    def _work() -> None:
        FLAG.set(flag)
        status: JobStatus = "done"
        error = None
        try:
            work()
        except Cancelled:
            status = "cancelled"
        except Exception as exc:  # never let the thread die silently
            status, error = "error", config.scrub(str(exc))
        with _LOCK:
            job["status"], job["error"] = status, error
            _FLAGS.pop(job_id)
        progress.forget(job_id)

    threading.Thread(target=_work, daemon=True, name=f"scan-{job_id}").start()


def _forget_old() -> None:
    """Drop the oldest finished jobs. Call it with the lock."""
    for jobs in (_JOBS, _BATCHES):
        finished = [k for k, j in jobs.items() if j["status"] != "running"]
        for job_id in finished[: max(0, len(finished) - MAX_KEPT)]:
            del jobs[job_id]


def cancel(job_id: str) -> bool:
    """Stop a scan or a batch. False: it does not run."""
    with _LOCK:
        flag = _FLAGS.get(job_id)
    if flag:
        flag.set()
    return flag is not None


def _check_capacity() -> None:
    """Raise if no scan can start now. Call it with the lock."""
    running = [
        *(j["scan_id"] for j in _JOBS.values() if j["status"] == "running"),
        *(b["batch_id"] for b in _BATCHES.values() if b["status"] == "running"),
    ]
    if len(running) >= MAX_RUNNING:
        raise RuntimeError(
            f"{len(running)} scans are already running ({', '.join(running)}). "
            "Poll scan_status until one finishes."
        )


def start_scan(request: ScanRequest, authorization: Authorization) -> dict:
    return _start(partial(run_scan, request, authorization))


def start_verify(scan_id: str, authorization: Authorization) -> dict:
    return _start(partial(verify_scan, scan_id, authorization))


def start_scope_scan(scope: Scope, authorization: Authorization) -> dict:
    return _start(partial(run_scope_scan, scope, authorization))


def start_company_scan(
    company: str,
    domains: list[str],
    not_mine: list[str] | None,
    authorization: Authorization,
    scope: Scope | None = None,
) -> dict:
    for domain in [*domains, *(not_mine or [])]:
        normalize_domain(domain)
    normalize_fact(company)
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
    """Start a scan on a background thread, and return its scan_id at once."""
    with _LOCK:
        _check_capacity()
        _forget_old()
        scan_id = uuid.uuid4().hex[:8]
        job = _JOBS[scan_id] = {
            "scan_id": scan_id,
            "status": "running",
            "result": None,
            "error": None,
        }

    def _scan() -> None:
        job["result"] = scan(run_id=scan_id).model_dump()

    _run(scan_id, job, _scan)
    return {"scan_id": scan_id, "status": "running"}


def start_batch(
    targets: list[ScanRequest], max_concurrency: int, authorization: Authorization
) -> dict:
    """Start the scans of many targets, and return the ``batch_id`` at once."""

    def _change(
        number: int, run_id: str, outcome: ScanState | Exception | None
    ) -> None:
        result = result_of(outcome) if isinstance(outcome, ScanState) else None
        with _LOCK:
            scan = _BATCHES[batch_id]["scans"][number]
            scan["scan_id"], scan["result"] = run_id, result
            scan["status"] = "done" if result else "running"
            if isinstance(outcome, Exception):
                stopped = isinstance(outcome, Cancelled)
                scan["status"] = "cancelled" if stopped else "error"
                scan["error"] = "" if stopped else config.scrub(str(outcome))
        if outcome is not None:
            progress.forget(run_id)

    with _LOCK:
        _check_capacity()
        _forget_old()
        batch_id = uuid.uuid4().hex[:8]
        batch = _BATCHES[batch_id] = {
            "batch_id": batch_id,
            "status": "running",
            "scans": [
                {
                    "target": target.label,
                    "status": "waiting",
                    "scan_id": "",
                    "result": None,
                    "error": "",
                }
                for target in targets
            ],
            "error": None,
        }

    def _scans() -> None:
        run_batch(targets, max_concurrency, authorization, _change)
        # a target that never started
        check()

    _run(batch_id, batch, _scans)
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
