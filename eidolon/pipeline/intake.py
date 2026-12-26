"""From the request of the user to the first state of a scan."""

from __future__ import annotations

import logging
import uuid

from eidolon.core.authorization import Authorization
from eidolon.core.findings import Confidence
from eidolon.core.request import ScanRequest
from eidolon.core.state import ScanState, Selector
from eidolon.pipeline.decisions import earlier_decisions, merge_decisions

logger = logging.getLogger(__name__)


def intake(
    request: ScanRequest,
    run_id: str = "",
    authorization: Authorization | None = None,
) -> ScanState:
    given = request.identifiers()
    state = ScanState(
        run_id=run_id or uuid.uuid4().hex[:8],
        authorization=authorization,
        classifications=given,
        # what the user gave is the target; what the scan derives starts unverified
        selectors=[
            Selector(kind=c.type, value=c.value, confidence=Confidence.CONFIRMED)
            for c in given
        ],
        mine=request.mine,
        not_mine=request.not_mine,
        hide=request.hide,
        start_from=request.start_from,
        known=request.known,
        location_city=request.city,
        location_state=request.state,
        location_zip=request.zip_code,
    )
    logger.info("intake: %d identifiers, run_id=%s", len(given), state.run_id)
    try:
        return merge_decisions(state, *earlier_decisions(state))
    except Exception as exc:
        logger.warning("intake: could not read earlier decisions - %s", exc)
        return state
