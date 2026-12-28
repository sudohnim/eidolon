"""The summary and the risks, from the findings only."""

import logging

from eidolon.analysis.facts import (
    _state_identity_summary,
    _state_top_risks,
    _state_what_is_known,
)
from eidolon.core.state import AnalysisResult, ScanState

logger = logging.getLogger(__name__)


def analyze(state: ScanState) -> AnalysisResult:
    return AnalysisResult(
        identity_summary=_state_identity_summary(state),
        top_risks=_state_top_risks(state),
        what_is_known=_state_what_is_known(state),
    )


def analysis_node(state: ScanState) -> ScanState:
    analysis = analyze(state)
    logger.info("analysis: %d risks", len(analysis.top_risks))
    return state.model_copy(update={"analysis_result": analysis})
