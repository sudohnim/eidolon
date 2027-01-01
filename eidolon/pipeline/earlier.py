"""What an earlier scan of the same person knows, for this scan."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

from eidolon.core.findings import Credential, Finding, FindingAdapter
from eidolon.core.merge import merge_findings
from eidolon.core.repository import last_scan
from eidolon.core.state import ScanState

logger = logging.getLogger(__name__)

#: an older result can be out of date
MAX_AGE = timedelta(days=30)


def carry_node(state: ScanState) -> ScanState:
    """Keep the last known results of each source that failed. Without them,
    a broken source looks like a lower exposure."""
    failed = {r.name for r in state.results.values() if r.status == "error"}
    if not failed:
        return state
    try:
        last = last_scan(state)
        # without the answers of the user: this scan applies them again
        found = (last.get("found") or last).get("findings") or []
        old = FindingAdapter.validate_python(found)
    except Exception as exc:
        logger.warning("carry: no earlier scan - %s", type(exc).__name__)
        return state
    oldest = datetime.now(timezone.utc) - MAX_AGE
    kept: list[Finding] = []
    carried: dict[str, str] = {}
    for f in old:
        source, date = f.provenance.source, f.provenance.retrieved_at
        # the file holds a password only as a mask, so leave those out
        if source not in failed or isinstance(f, Credential) or not date:
            continue
        if date >= oldest:
            kept.append(f)
            # the local date, as on the report
            day = date.astimezone().strftime("%Y-%m-%d")
            carried[source] = min(carried.get(source, "9"), day)
    logger.info("carry: %d results of %d failed sources", len(kept), len(failed))
    return state.model_copy(
        update={
            "findings": merge_findings(state.findings, kept),
            "carried": carried,
        }
    )
