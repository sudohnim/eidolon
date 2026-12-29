"""The summary and the risks, from the findings only."""

import logging

from eidolon.analysis.facts import (
    identity_summary,
    top_risks,
    what_is_known,
)
from eidolon.core.state import AnalysisResult, ScanState

logger = logging.getLogger(__name__)


def analyze(state: ScanState) -> AnalysisResult:
    return AnalysisResult(
        identity_summary=identity_summary(state),
        top_risks=top_risks(state),
        what_is_known=what_is_known(state),
    )


def analysis_node(state: ScanState) -> ScanState:
    analysis = analyze(state)
    logger.info("analysis: %d risks", len(analysis.top_risks))
    return state.model_copy(update={"analysis_result": analysis})
