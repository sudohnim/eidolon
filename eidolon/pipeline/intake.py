"""From the request of the user to the first state of a scan."""

from __future__ import annotations

import logging
import uuid

from eidolon.core import subjects
from eidolon.core.authorization import Authorization
from eidolon.core.findings import Confidence
from eidolon.core.logging import keep_private
from eidolon.core.request import ScanRequest
from eidolon.core.state import InputClassification, ScanState, Selector

logger = logging.getLogger(__name__)


def intake(
    request: ScanRequest,
    run_id: str = "",
    authorization: Authorization | None = None,
) -> ScanState:
    state = ScanState(
        run_id=run_id or uuid.uuid4().hex[:8],
        authorization=authorization,
        classifications=request.identifiers(),
        mine=request.mine,
        not_mine=request.not_mine,
        hide=request.hide,
        start_from=request.start_from,
        known=request.known,
        location_city=request.city,
        location_state=request.state,
        location_zip=request.zip_code,
    )
    try:
        state = _remember(state)
    except Exception as exc:
        logger.warning("intake: no file for this person - %s", type(exc).__name__)
    logger.info("intake: %d identifiers", len(state.classifications))
    # what the user gave is the target; what the scan derives starts unverified
    selectors = [
        Selector(kind=c.type, value=c.value, confidence=Confidence.CONFIRMED)
        for c in state.classifications
    ]
    keep_private(*(s.value for s in selectors if s.kind != "org"))
    return state.model_copy(update={"selectors": selectors})


def _remember(state: ScanState) -> ScanState:
    """Add what the user said before, and keep what they say now."""
    with subjects.edit(state) as subject:
        subject.add(subjects.Subject.of(state))
    given = [c for c in state.classifications if c.type != "org"]
    given += [InputClassification(type="org", value=x) for x in subject.orgs]
    said = subject.model_dump(include={"mine", "not_mine", "hide", "start_from"})
    return state.model_copy(
        update={**said, "known": subject.known, "classifications": given}
    )
