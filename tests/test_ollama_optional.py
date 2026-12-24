"""Scan must finish even if the local LLM (Ollama) is unreachable."""

import json

import pytest

from eidolon.analysis import narrative
from eidolon.core.findings import Credential
from eidolon.core.state import InputClassification, ScanState
from eidolon.pipeline.correlate import correlation_planner_node


@pytest.fixture
def llm(monkeypatch, tmp_path):
    """Real mode with a fake ChatOllama; set ``llm["answer"]`` to a str or error."""
    box = {"answer": ConnectionError("ollama is down")}

    class _Fake:
        def __init__(self, *a, **k):
            pass

        def invoke(self, *a, **k):
            if isinstance(box["answer"], Exception):
                raise box["answer"]
            return type("Message", (), {"content": box["answer"]})()

    monkeypatch.setenv("TEST_MODE", "false")
    monkeypatch.setenv("AI_SUMMARY", "true")
    monkeypatch.setenv("RESULTS_OUTPUT_PATH", str(tmp_path))
    monkeypatch.setattr(narrative, "ChatOllama", _Fake)
    return box


def _state(*credential_emails: str) -> ScanState:
    return ScanState(
        raw_input="jane.doe@b.com",
        classifications=[
            InputClassification(
                type="email", value="jane.doe@b.com", raw="jane.doe@b.com"
            )
        ],
        findings=[
            Credential(dedup_key=e, title="leak", email=e) for e in credential_emails
        ],
    )


def test_analysis_completes_without_ollama(llm):
    out = narrative.analysis_node(_state("jane.doe@b.com")).analysis_result
    assert out["overall_risk_level"] == "low"
    assert out["identity_summary"]


def test_severities_come_from_the_findings_and_not_from_the_model(llm):
    llm["answer"] = "Hello."
    out = narrative.analysis_node(_state("jane.doe@b.com")).analysis_result
    assert out["broker_exposure_severity"] == "none"
    assert out["identity_summary"] == "Hello."


def test_analysis_falls_back_when_the_answer_has_no_sentence(llm):
    llm["answer"] = json.dumps({"not": "a sentence"})
    out = narrative.analysis_node(_state("jane.doe@b.com")).analysis_result
    assert out["identity_summary"].startswith("This scan found nothing")


def test_the_model_writes_no_summary_unless_asked(llm, monkeypatch):
    monkeypatch.delenv("AI_SUMMARY")
    llm["answer"] = "82 of your accounts show your phone number."
    out = narrative.analysis_node(_state("jane.doe@b.com")).analysis_result
    assert "82" not in out["identity_summary"]


def test_planner_keeps_deterministic_pivots_without_ollama(llm):
    plan = correlation_planner_node(_state("jane.doe+x@b.com")).correlation_plan
    assert [p["value"] for p in plan] == ["jane.doe+x@b.com"]


def test_planner_ignores_the_scan_target_and_ungrounded_pivots(llm):
    assert correlation_planner_node(_state("Jane.Doe@b.com")).correlation_plan == []

    llm["answer"] = json.dumps(
        {"pivots": [{"type": "email", "value": "stranger@c.com"}, "junk"]}
    )
    plan = correlation_planner_node(_state("jane.doe+x@b.com")).correlation_plan
    assert [p["value"] for p in plan] == ["jane.doe+x@b.com"]
