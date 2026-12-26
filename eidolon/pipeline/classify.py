"""Input classification and intake node."""

import logging
import re
import uuid
from typing import Literal

from eidolon.core.findings import Confidence
from eidolon.core.state import InputClassification, KnownFacts, ScanState, Selector
from eidolon.pipeline.decisions import earlier_decisions, merge_decisions

logger = logging.getLogger(__name__)

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
PHONE_RE = re.compile(r"^\+?1?\d{10}$")
_OTHER_LINES = (
    *("city:", "state:", "zip:", "mine:", "not-mine:"),
    *("employer:", "school:", "past-place:", "middle:", "born:"),
    *("hide:", "from:"),
)


def _classify_input(raw: str) -> list[InputClassification]:
    """Parse the raw input string into structured classifications."""
    out: list[InputClassification] = []
    for line in raw.strip().splitlines():
        line = line.strip()
        if not line:
            continue
        # Structured format: "type:value"
        if line.startswith(("email:", "phone:", "name:", "org:", "username:")):
            kind, _, value = line.partition(":")
            type_map: dict[
                str, Literal["email", "phone", "name", "org", "username"]
            ] = {
                "email": "email",
                "phone": "phone",
                "name": "name",
                "org": "org",
                "username": "username",
            }
            out.append(
                InputClassification(
                    type=type_map[kind.strip().lower()], value=value.strip(), raw=line
                )
            )
        elif line.startswith(_OTHER_LINES):
            # location, decisions and known facts are handled separately
            continue
        else:
            # Fallback: regex-based classification for bare strings
            item = _classify_bare(line)
            if item:
                out.append(item)
    return out


def _classify_bare(raw: str) -> InputClassification | None:
    """Classify a bare string without type prefix."""
    raw = raw.strip()
    if not raw:
        return None
    if EMAIL_RE.match(raw):
        return InputClassification(type="email", value=raw.lower(), raw=raw)
    # Try phone normalization first (handles formats like 555-123-4567)
    digits = re.sub(r"\D", "", raw)
    if len(digits) == 10:
        return InputClassification(type="phone", value=f"+1{digits}", raw=raw)
    if PHONE_RE.match(raw):
        return InputClassification(type="phone", value=raw, raw=raw)
    words = raw.split()
    if 2 <= len(words) <= 4 and all(w[0].isupper() for w in words if w):
        return InputClassification(type="name", value=raw, raw=raw)
    # Treat unrecognized as org
    return InputClassification(type="org", value=raw, raw=raw)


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
