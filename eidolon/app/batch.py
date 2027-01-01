"""run_batch: scans of many targets at the same time."""

from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from pydantic import ValidationError

from eidolon import config
from eidolon.app.runner import scan_person
from eidolon.core import people
from eidolon.core.authorization import Authorization
from eidolon.core.request import ScanRequest, problems
from eidolon.core.state import ScanState

logger = logging.getLogger(__name__)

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
) -> list[ScanState]:
    """The finished scans in the order of the targets, without those that died.
    Raises only if every scan died. ``authorization`` covers each target."""
    if not targets:
        return []
    if max_concurrency < 1:
        raise ValueError("max_concurrency must be >= 1")
    found = [people.remember(target).id for target in targets]
    if len({*found}) < len(found):
        raise ValueError("two targets are the same person")

    def _one(person: str) -> ScanState | Exception:
        try:
            return scan_person(person, authorization)
        except Exception as exc:
            logger.error("the scan of %s failed: %s", person, config.scrub(str(exc)))
            return exc

    logger.info("batch: %d targets, %d at a time", len(targets), max_concurrency)
    with ThreadPoolExecutor(max_workers=max_concurrency) as pool:
        outcomes = list(pool.map(_one, found))
    states = [x for x in outcomes if isinstance(x, ScanState)]
    if not states:
        raise next(x for x in outcomes if isinstance(x, Exception))
    return states
