"""LLM narrative analysis: identity summary, top risks, severities."""

import json
import logging
import re
from pathlib import Path

from langchain_ollama import ChatOllama

from eidolon import config
from eidolon.analysis.digest import NO_FINDINGS, _build_analysis_digest
from eidolon.analysis.facts import _claim_is_ungrounded, area_records
from eidolon.analysis.prompts import ANALYSIS_PROMPT
from eidolon.analysis.risk import (
    _filter_top_risks,
    _normalize_what_is_known,
    _state_identity_summary,
    _state_risk_floor,
    _state_what_is_known,
)
from eidolon.config import is_test_mode
from eidolon.core.findings import Confidence
from eidolon.core.state import AnalysisResult, ScanState

logger = logging.getLogger(__name__)


def _parse_json_tolerant(text: str) -> dict | list:
    """Parse JSON with tolerance for common LLM errors."""
    text = text.strip()
    # Remove markdown code fences
    if text.startswith("```"):
        text = re.sub(r"^```\w*\n", "", text)
        text = re.sub(r"\n```$", "", text)
    # Find first { or [
    start = min((text.find(c) for c in "{[" if text.find(c) != -1), default=0)
    end = max(text.rfind("}"), text.rfind("]"))
    if start >= 0 and end > start:
        text = text[start : end + 1]
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        # Try to fix common issues
        text = re.sub(r",\s*([}\]])", r"\1", text)  # trailing commas
        text = re.sub(
            r"([{\[,])\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*:", r'\1 "\2":', text
        )  # unquoted keys
        try:
            value = json.loads(text)
        except json.JSONDecodeError as e:
            logger.warning("JSON parse failed: %s", e)
            return {}
    # A scalar JSON value (0, "x", null, true) is not an analysis document —
    # forcing it into a dict here would crash the caller's .get() chains.
    return value if isinstance(value, (dict, list)) else {}


def _ask_llm(prompt: str) -> dict:
    """Parsed JSON from the local LLM; {} when it is down, slow or off-format."""
    try:
        llm = ChatOllama(
            model=config.get("OLLAMA_MODEL"),
            base_url=config.get("OLLAMA_HOST"),
            temperature=0,
            format="json",
            num_ctx=8192,  # the default cuts the scan data off the prompt
            num_predict=1024,
            client_kwargs={"timeout": float(config.get("OLLAMA_TIMEOUT"))},
        )
        content = llm.invoke(prompt).content
        parsed = _parse_json_tolerant(
            content if isinstance(content, str) else str(content)
        )
    except Exception as exc:
        logger.error("Ollama gave no answer (%s); continuing without it", exc)
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _severity(value: object) -> str:
    level = str(value).lower()
    if level == "critical":
        return "high"
    return level if level in ("high", "medium", "low") else "none"


def _save_raw_response(state: ScanState, raw: str, exc: Exception) -> None:
    """Save raw LLM response for debugging."""
    output_path = config.get("RESULTS_OUTPUT_PATH")
    if not is_test_mode() and output_path:
        out = Path(output_path) / f"{state.run_id}_analysis_raw.txt"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(f"ERROR: {exc}\n\nRAW:\n{raw}")
        logger.debug("Saved raw analysis to %s", out)


def _postprocess_analysis(state: ScanState, analysis: dict) -> dict:
    """Post-process LLM analysis: filter risks, normalize known, merge remediation."""
    from eidolon.analysis.risk import _finalize_remediation

    # Filter top risks
    risks = analysis.get("top_risks", [])
    if not isinstance(risks, list):
        risks = []
    risks = [str(r) for r in risks]
    risks = _filter_top_risks(risks, state)
    if records := area_records(state):
        newest = records[0]
        sure = newest.confidence == Confidence.CONFIRMED
        doubt = "" if sure else ", if this record is yours"
        risks = [
            f"Someone could look up your name in {newest.register_name} and get "
            f"{newest.address}{doubt}.",
            *risks,
        ][:5]

    # Normalize what_is_known - fall back to deterministic if LLM provides nothing
    known = analysis.get("what_is_known", {})
    if isinstance(known, dict) and known:
        known = _normalize_what_is_known(known)
    else:
        known = _normalize_what_is_known(_state_what_is_known(state))

    # Merge remediation (deterministic wins)
    llm_rem = analysis.get("remediation", {})
    if not isinstance(llm_rem, dict):
        llm_rem = {}
    remediation = _finalize_remediation(state, llm_rem)

    # Identity summary: prefer the LLM's, but if it asserts a category the scan
    # never found (fabricated breach/leak/address — an 8B model parrots prompt
    # examples when breach tools return nothing), fall back to the grounded one.
    identity = analysis.get("identity_summary")
    if not identity or _claim_is_ungrounded(identity, state):
        identity = _state_identity_summary(state)

    # Risk score is DETERMINISTIC — grounded in findings, never the LLM's number.
    # The model writes narrative only; letting it set the score lets a
    # hallucination drive the headline (dogfood: 85/HIGH on an accounts-only scan
    # because max(llm=85, floor=0) took the fabricated 85).
    risk_score = _state_risk_floor(state)

    # Risk level
    if risk_score >= 70:
        level = "high"
    elif risk_score >= 40:
        level = "medium"
    else:
        level = "low"

    return {
        "overall_risk_score": risk_score,
        "overall_risk_level": level,
        "identity_summary": identity,
        "top_risks": risks,
        "what_is_known": known,
        "remediation": remediation,
        "breach_severity": _severity(analysis.get("breach_severity")),
        "broker_exposure_severity": _severity(analysis.get("broker_exposure_severity")),
        "account_exposure_severity": _severity(
            analysis.get("account_exposure_severity")
        ),
    }


def _validate_analysis(analysis: dict) -> None:
    """Validate the analysis dict structure using pydantic."""
    AnalysisResult(**analysis)


def analysis_node(state: ScanState) -> ScanState:
    """Run the LLM analysis and produce the AnalysisResult."""
    if is_test_mode():
        # Fixture response for tests - load real fixture matching report expectations
        from eidolon.utils import load_fixture

        analysis = load_fixture("analysis")
    else:
        digest = _build_analysis_digest(state)
        prompt = ANALYSIS_PROMPT + "\n\nSCAN RESULTS:\n" + digest

        analysis = {} if digest == NO_FINDINGS else _ask_llm(prompt)

    # Post-process and validate
    try:
        processed = _postprocess_analysis(state, analysis)
        _validate_analysis(processed)
    except Exception as e:
        logger.error(
            "LLM analysis is unusable (%s); using findings only", type(e).__name__
        )
        _save_raw_response(state, str(analysis), e)
        processed = _postprocess_analysis(state, {})

    result = AnalysisResult(**processed)
    logger.info(
        "analysis: risk_score=%d level=%s",
        result.overall_risk_score,
        result.overall_risk_level,
    )
    # Store as dict for LangGraph state compatibility
    return state.model_copy(update={"analysis_result": result.model_dump()})
