"""LLM narrative analysis: the identity summary."""

import json
import logging
import re
from pathlib import Path

from langchain_ollama import ChatOllama

from eidolon import config
from eidolon.analysis.digest import NO_FINDINGS, build_narrative_digest
from eidolon.analysis.facts import _claim_is_ungrounded
from eidolon.analysis.prompts import (
    ANALYSIS_PROMPT,
    ANSWER_PROMPT,
    MALWARE_PROMPT,
    NOT_PROVEN_PROMPT,
)
from eidolon.analysis.risk import (
    _normalize_what_is_known,
    _state_identity_summary,
    _state_risk_floor,
    _state_top_risks,
    _state_what_is_known,
)
from eidolon.config import is_test_mode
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


def _ask_text(prompt: str) -> str:
    """One paragraph from the local LLM; "" when it is down or slow."""
    try:
        content = _chat(prompt, num_predict=300)
    except Exception as exc:
        logger.error("Ollama gave no answer (%s); continuing without it", exc)
        return ""
    # a small model can repeat itself or stop in the middle of a sentence
    sentences = re.findall(r"[^.!?]+(?:[.!?](?!\s|$)[^.!?]*)*[.!?](?=\s|$)", content)
    return " ".join(dict.fromkeys(s.strip() for s in sentences[:5]))


def _chat(prompt: str, num_predict: int, json_only: bool = False) -> str:
    llm = ChatOllama(
        model=config.get("OLLAMA_MODEL"),
        base_url=config.get("OLLAMA_HOST"),
        temperature=0,
        format="json" if json_only else "",
        num_ctx=8192,  # the default cuts the scan data off the prompt
        num_predict=num_predict,
        client_kwargs={"timeout": float(config.get("OLLAMA_TIMEOUT"))},
    )
    content = llm.invoke(prompt).content
    return content if isinstance(content, str) else str(content)


def _ask_llm(prompt: str) -> dict:
    """Parsed JSON from the local LLM; {} when it is down, slow or off-format."""
    try:
        parsed = _parse_json_tolerant(_chat(prompt, num_predict=1024, json_only=True))
    except Exception as exc:
        logger.error("Ollama gave no answer (%s); continuing without it", exc)
        return {}
    return parsed if isinstance(parsed, dict) else {}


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


def _save_raw_response(state: ScanState, raw: str, exc: Exception) -> None:
    """Save raw LLM response for debugging."""
    output_path = config.get("RESULTS_OUTPUT_PATH")
    if not is_test_mode() and output_path:
        out = Path(output_path) / f"{state.run_id}_analysis_raw.txt"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(f"ERROR: {exc}\n\nRAW:\n{raw}")
        logger.debug("Saved raw analysis to %s", out)


def _postprocess_analysis(state: ScanState, analysis: dict) -> dict:
    """Keep the narrative of the model; facts and advice come from the findings."""
    from eidolon.analysis.risk import _build_deterministic_remediation

    known = _normalize_what_is_known(_state_what_is_known(state))

    remediation = _build_deterministic_remediation(state)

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
        "top_risks": _state_top_risks(state),
        "what_is_known": known,
        "remediation": remediation,
        "breach_severity": _severity(state, Breach, Credential, InfostealerLog),
        "broker_exposure_severity": _severity(state, BrokerExposure),
        "account_exposure_severity": _severity(state, Account),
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
        digest = build_narrative_digest(state)
        malware = MALWARE_PROMPT if state.findings_of(InfostealerLog) else ""
        doubt = NOT_PROVEN_PROMPT if "NOT PROVEN" in digest else ""
        rules = ANALYSIS_PROMPT + malware + doubt + ANSWER_PROMPT
        prompt = rules + "\n\nSCAN RESULTS:\n" + digest

        wanted = config.get("AI_SUMMARY") == "true" and digest != NO_FINDINGS
        summary = _ask_text(prompt) if wanted else ""
        analysis = {"identity_summary": summary}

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
