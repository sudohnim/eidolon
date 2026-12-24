"""run_batch — bounded concurrent multi-target scans (SCALE.1).

The single-target path (``run_scan``, one identity per invocation) is unchanged;
``run_batch`` runs the same compiled graph per target under a bounded pool and
returns one ``ScanState`` per target. Escaping a single identity via concurrency
on top of the per-target path — never by changing it.

Chosen design (per PLAN.md §0 — simplicity + robustness over cleverness): a
bounded ``ThreadPoolExecutor`` running the compiled graph directly per target.
A worker/greenlet pool with per-target backpressure would add a job-queue layer
with no payoff at this stage — the graph invoke is the expensive, bounded step,
and ``ThreadPoolExecutor(max_workers=...)`` caps it cleanly. Order of targets is
preserved (``pool.map``) so batch output lines up with the input.

Isolation: each target mints its own ``run_id`` in intake and writes its own
report artifact; nothing mutable is shared between targets. The ONE thing that
_is_ shared, deliberately, is the OPSEC per-vendor pacing map (SCALE.3) — two
targets hitting the same vendor are paced as one, so concurrent scans cannot
blow a quota or raise attribution signal by doubling call rate.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from eidolon import config
from eidolon.core.authorization import Authorization
from eidolon.core.runner import build_raw_input
from eidolon.core.state import ScanState

logger = logging.getLogger(__name__)

#: (position of the target, scan id, None at the start and then the outcome)
OnChange = Callable[[int, str, ScanState | Exception | None], None]

#: target dict keys run_batch understands (mirrors run_scan kwargs)
TARGET_KEYS = ("email", "phone", "name", "username", "city", "state", "zip_code", "zip")


def parse_target_line(line: str) -> dict[str, str]:
    """Parse one --targets-file line into a target dict.

    Grammar: ``key:value`` tokens separated by ``;`` (a semicolon, not a space,
    so values may contain spaces). Unknown keys are dropped with a warning
    — a typo must not silently produce a broken target.

    Examples:
      ``email:target@example.com``
      ``name:John Smith;state:CA``
    """
    target: dict[str, str] = {}
    for token in line.split(";"):
        token = token.strip()
        if not token:
            continue
        key, _, value = token.partition(":")
        key = key.strip().lower()
        value = value.strip()
        if not key or not value:
            logger.warning("targets-file: dropping malformed token %r", token)
            continue
        if key == "zip":
            key = "zip_code"
        if key not in TARGET_KEYS:
            logger.warning("targets-file: dropping unknown key %r", key)
            continue
        target[key] = value
    return target


def label(target: dict[str, str]) -> str:
    """The target in one word: its email, phone, name or username."""
    return next((str(target[k]) for k in TARGET_KEYS[:4] if target.get(k)), "")


def check_targets(targets: list[dict[str, str]]) -> list[str]:
    """The input of each scan. Raises ValueError before any scan starts."""
    inputs = []
    for number, target in enumerate(targets, 1):
        if unknown := set(target) - set(TARGET_KEYS):
            raise ValueError(f"target {number}: unknown {', '.join(sorted(unknown))}")
        fields: dict[str, Any] = {
            "zip_code" if k == "zip" else k: v for k, v in target.items() if v
        }
        try:
            inputs.append(build_raw_input(**fields))
        except ValueError as exc:
            raise ValueError(f"target {number}: {exc}") from exc
    return inputs


def run_batch(
    targets: list[dict[str, str]],
    max_concurrency: int = 3,
    authorization: Authorization | None = None,
    on_change: OnChange = lambda number, run_id, outcome: None,
) -> list[ScanState]:
    """Scan ``targets`` concurrently under a ``max_concurrency`` pool cap.

    Each dict holds run_scan kwargs (``email`` / ``phone`` / ``name`` /
    ``city`` / ``state`` / ``zip_code``). Returns one independent ``ScanState``
    per target (own run_id, own report path), in input order, without the
    targets whose scan died. Raises only if every scan died.

    ``authorization`` covers the whole batch (one operator attestation); each
    target's scan is stamped and audit-logged individually, so the audit trail
    has one entry per identity scanned.
    """
    if not targets:
        return []
    if max_concurrency < 1:
        raise ValueError("max_concurrency must be >= 1")
    inputs = check_targets(targets)

    from eidolon.core.authorization import record_authorization
    from eidolon.pipeline.graph import build_graph

    graph = build_graph()
    auth = authorization or Authorization.unattested()
    if not auth.is_attested:
        logger.warning(
            "batch running WITHOUT an authorization attestation (recorded as "
            "'unattested' per target)"
        )

    def _one(number: int) -> ScanState | Exception:
        run_id = uuid.uuid4().hex[:8]
        record_authorization(auth, scan_id=run_id, target=label(targets[number]))
        on_change(number, run_id, None)
        state = ScanState(raw_input=inputs[number], run_id=run_id, authorization=auth)
        outcome: ScanState | Exception
        try:
            outcome = ScanState.model_validate(graph.invoke(state))
        except Exception as exc:
            logger.error("target %d failed: %s", number + 1, config.scrub(str(exc)))
            outcome = exc
        on_change(number, run_id, outcome)
        return outcome

    logger.info(
        "batch: %d targets, max_concurrency=%d (pacing shared process-wide)",
        len(targets),
        max_concurrency,
    )
    with ThreadPoolExecutor(max_workers=max_concurrency) as pool:
        outcomes = list(pool.map(_one, range(len(targets))))
    states = [x for x in outcomes if isinstance(x, ScanState)]
    if not states:
        raise next(x for x in outcomes if isinstance(x, Exception))
    return states
