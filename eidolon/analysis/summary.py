"""The score, the summary, the risks and the advice, from the findings only."""

import logging

from eidolon.analysis.facts import (
    _state_identity_summary,
    _state_risk_floor,
    _state_top_risks,
    _state_what_is_known,
)
from eidolon.analysis.remediation import _build_deterministic_remediation
from eidolon.core.findings import (
    Account,
    Breach,
    BrokerExposure,
    Credential,
    Finding,
    InfostealerLog,
)
from eidolon.core.state import AnalysisResult, ScanState

logger = logging.getLogger(__name__)


def _severity(state: ScanState, *kinds: type[Finding]) -> str:
    """The worst severity of these findings that can be about the target."""
    levels = {
        f.severity.value
        for kind in kinds
        for f in state.findings_of(kind)
        if f.confidence != "unverified"
    }
    if levels & {"critical", "high"}:
        return "high"
    return next((level for level in ("medium", "low") if level in levels), "none")


def analyze(state: ScanState) -> dict:
    score = _state_risk_floor(state)
    fields = {
        "overall_risk_score": score,
        "overall_risk_level": (
            "high" if score >= 70 else "medium" if score >= 40 else "low"
        ),
        "identity_summary": _state_identity_summary(state),
        "top_risks": _state_top_risks(state),
        "what_is_known": _state_what_is_known(state),
        "remediation": _build_deterministic_remediation(state),
        "breach_severity": _severity(state, Breach, Credential, InfostealerLog),
        "broker_exposure_severity": _severity(state, BrokerExposure),
        "account_exposure_severity": _severity(state, Account),
    }
    return AnalysisResult.model_validate(fields).model_dump()


def analysis_node(state: ScanState) -> ScanState:
    analysis = analyze(state)
    logger.info(
        "analysis: risk_score=%d level=%s",
        analysis["overall_risk_score"],
        analysis["overall_risk_level"],
    )
    return state.model_copy(update={"analysis_result": analysis})
