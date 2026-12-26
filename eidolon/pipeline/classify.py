"""Input classification and intake node."""

import logging
import uuid

from eidolon.core.findings import Confidence
from eidolon.core.state import InputClassification, KnownFacts, ScanState, Selector
from eidolon.pipeline.decisions import earlier_decisions, merge_decisions

logger = logging.getLogger(__name__)

_KINDS = ("email", "phone", "name", "org", "username")


def _classify_input(raw: str) -> list[InputClassification]:
    """The identifiers in the "type:value" lines."""
    lines = [(line.strip(), *line.strip().partition(":")) for line in raw.splitlines()]
    return [
        InputClassification.model_validate(
            {"type": kind, "value": value.strip(), "raw": line}
        )
        for line, kind, _, value in lines
        if kind in _KINDS
    ]


def _location(raw: str) -> dict[str, str]:
    """The city, state and zip lines, as ScanState fields."""
    out: dict[str, str] = {}
    for line in raw.splitlines():
        kind, _, value = line.strip().partition(":")
        if kind in ("city", "state", "zip") and value.strip():
            out[f"location_{kind}"] = value.strip()
    return out


def _known(raw: str) -> KnownFacts:
    born = _decisions(raw, "born")
    return KnownFacts(
        employers=_decisions(raw, "employer"),
        schools=_decisions(raw, "school"),
        past_places=_decisions(raw, "past-place"),
        middle_name=next(iter(_decisions(raw, "middle")), ""),
        birth_year=int(born[0]) if born else None,
    )


def _decisions(raw: str, kind: str) -> list[str]:
    lines = [line.strip().partition(":") for line in raw.splitlines()]
    return [value.strip() for k, _, value in lines if k == kind and value.strip()]


def intake_node(state: ScanState) -> ScanState:
    """Parse raw_input, mint run_id, and seed the classifications."""
    classifications = _classify_input(state.raw_input)
    run_id = state.run_id or uuid.uuid4().hex[:8]
    logger.info("intake: %d classifications, run_id=%s", len(classifications), run_id)
    # Operator-supplied selectors ARE the target by definition — entity
    # resolution's anchor. Anything the scan derives later starts unverified.
    selectors = [
        Selector(
            kind=c.type,
            value=c.value,
            origin="input",
            confidence=Confidence.CONFIRMED,
        )
        for c in classifications
    ]
    state = state.model_copy(
        update={
            "mine": _decisions(state.raw_input, "mine"),
            "not_mine": _decisions(state.raw_input, "not-mine"),
            "hide": _decisions(state.raw_input, "hide"),
            "start_from": _decisions(state.raw_input, "from"),
            "known": _known(state.raw_input),
            "classifications": classifications,
            "selectors": selectors,
            "run_id": run_id,
            **_location(state.raw_input),
        }
    )
    try:
        return merge_decisions(state, *earlier_decisions(state))
    except Exception as exc:
        logger.warning("intake: could not read earlier decisions - %s", exc)
        return state
