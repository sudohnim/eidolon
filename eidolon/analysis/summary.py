"""The score, the summary and the risks, from the findings only."""

import logging

from eidolon.analysis.facts import (
    _state_identity_summary,
    _state_risk_floor,
    _state_top_risks,
    _state_what_is_known,
)
from eidolon.core.state import AnalysisResult, ScanState

logger = logging.getLogger(__name__)


def analyze(state: ScanState) -> AnalysisResult:
    score = _state_risk_floor(state)
    return AnalysisResult(
        overall_risk_score=score,
        overall_risk_level=(
            "high" if score >= 70 else "medium" if score >= 40 else "low"
        ),
        identity_summary=_state_identity_summary(state),
        top_risks=_state_top_risks(state),
        what_is_known=_state_what_is_known(state),
    )


def analysis_node(state: ScanState) -> ScanState:
    analysis = analyze(state)
    logger.info(
        "analysis: risk_score=%s level=%s",
        analysis.overall_risk_score,
        analysis.overall_risk_level,
    )
    return state.model_copy(update={"analysis_result": analysis})
