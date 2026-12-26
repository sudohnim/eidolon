"""run_batch: scans of many targets at the same time.

The targets share only the pacing of the vendors, so two scans do not double the
number of calls to one vendor.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Callable
from typing import Any

from pydantic import ValidationError

from eidolon import config
from eidolon.core.authorization import Authorization
from eidolon.core.cancel import Cancelled, Pool, check
from eidolon.core.request import ScanRequest, problems
from eidolon.core.runner import scan_person
from eidolon.core.state import ScanState

logger = logging.getLogger(__name__)

#: (position of the target, scan id, None at the start and then the outcome)
OnChange = Callable[[int, str, ScanState | Exception | None], None]

_SHORT = {"zip": "zip_code", "from": "start_from"}


def parse_target(line: str) -> ScanRequest:
    """One line of a targets file: "name:John Smith;state:CA;hide:address".

    The keys are the names of the CLI flags. Raises ValueError on a wrong line.
    """
    fields: dict[str, Any] = {}
    known = ScanRequest.model_fields
    for token in filter(None, map(str.strip, line.split(";"))):
        key, _, value = token.partition(":")
        key = key.strip().lower().replace("-", "_")
        key = _SHORT.get(key, f"{key}s" if f"{key}s" in known else key)
        if key in known and isinstance(known[key].default, list):
            fields.setdefault(key, []).append(value.strip())
        else:
            fields[key] = value.strip()
    try:
        return ScanRequest.model_validate(fields)
    except ValidationError as exc:
        raise ValueError(problems(exc)) from exc


def run_batch(
    targets: list[ScanRequest],
    max_concurrency: int = 3,
    authorization: Authorization | None = None,
    on_change: OnChange = lambda number, run_id, outcome: None,
) -> list[ScanState]:
    """The finished scans in the order of the targets, without those that died.
    Raises only if every scan died. ``authorization`` covers each target."""
    if not targets:
        return []
    if max_concurrency < 1:
        raise ValueError("max_concurrency must be >= 1")

    def _one(number: int) -> ScanState | Exception:
        run_id = uuid.uuid4().hex[:8]
        outcome: ScanState | Exception
        try:
            check()
            on_change(number, run_id, None)
            outcome = scan_person(targets[number], authorization, run_id)
        except Cancelled as exc:
            outcome = exc
        except Exception as exc:
            logger.error("target %d failed: %s", number + 1, config.scrub(str(exc)))
            outcome = exc
        on_change(number, run_id, outcome)
        return outcome

    logger.info("batch: %d targets, %d at a time", len(targets), max_concurrency)
    with Pool(max_workers=max_concurrency) as pool:
        outcomes = list(pool.map(_one, range(len(targets))))
    states = [x for x in outcomes if isinstance(x, ScanState)]
    if not states:
        raise next(x for x in outcomes if isinstance(x, Exception))
    return states
