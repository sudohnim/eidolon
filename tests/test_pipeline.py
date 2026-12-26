import os
import shutil
from pathlib import Path

import pytest

os.environ["TEST_MODE"] = "true"
os.environ.setdefault("HIBP_API_KEY", "test")
os.environ.setdefault("APIFY_API_TOKEN", "test")
os.environ.setdefault("APIFY_ACTOR_ID", "test")
os.environ.setdefault("GOOGLE_CSE_API_KEY", "test")
os.environ.setdefault("GOOGLE_CSE_ID", "test")
os.environ.setdefault("OLLAMA_HOST", "http://localhost:11434")
os.environ["RESULTS_OUTPUT_PATH"] = "/tmp/osint_test_output/"
os.environ["AI_PLATFORMS"] = "claude,chatgpt,gemini,grok"

from eidolon.core import repository
from eidolon.core.state import AnalysisResult, PipelineState
from eidolon.pipeline.steps import run_steps


@pytest.fixture(autouse=True)
def cleanup_output():
    yield
    out = Path("/tmp/osint_test_output")
    if out.exists():
        shutil.rmtree(out)


class TestFullPipeline:
    def test_classifications_populated(self):
        state = PipelineState(raw_input="test@example.com")
        result = run_steps(state)
        classifications = result.classifications
        assert len(classifications) == 1
        assert classifications[0].type == "email"

    def test_results_envelope_present(self):
        state = PipelineState(raw_input="test@example.com")
        result = run_steps(state)
        results = result.results
        assert results is not None
        # every email-applicable source ran and recorded its envelope
        for name in (
            "hibp",
            "dehashed",
            "whoxy",
            "paste",
            "stealer",
            "gravatar",
            "github",
            "pgp",
            "holehe",
            "blackbird",
            "maigret",
            "ghunt",
            "commoncrawl",
        ):
            assert name in results, f"{name} missing from results"
            assert results[name].status == "ok"

    def test_findings_populated(self):
        state = PipelineState(raw_input="test@example.com")
        result = run_steps(state)
        findings = result.findings
        assert findings
        kinds = {f.kind for f in findings}
        assert "breach" in kinds and "credential" in kinds

    def test_mitre_techniques_present(self):
        state = PipelineState(raw_input="test@example.com")
        result = run_steps(state)
        techniques = result.mitre_techniques
        assert techniques  # the fixture scan has infostealer + password signals
        assert all(t.technique_id.startswith("T") for t in techniques)

    def test_analysis_result_present(self):
        state = PipelineState(raw_input="test@example.com")
        result = run_steps(state)
        assert result.analysis_result is not None

    def test_analysis_result_validates(self):
        state = PipelineState(raw_input="test@example.com")
        result = run_steps(state)
        analysis = AnalysisResult(**result.analysis_result)
        assert 0 <= analysis.overall_risk_score <= 100
        assert analysis.overall_risk_level in ("high", "medium", "low")

    def test_the_scan_is_saved(self):
        state = PipelineState(raw_input="test@example.com")
        result = run_steps(state)
        assert repository.scan_path(result.run_id)

    def test_name_input_classifies_correctly(self):
        state = PipelineState(raw_input="John Doe")
        result = run_steps(state)
        assert result.classifications[0].type == "name"

    def test_multiple_inputs_all_classified(self):
        state = PipelineState(raw_input="test@example.com\nJohn Doe\n555-123-4567")
        result = run_steps(state)
        assert len(result.classifications) == 3
        types = {c.type for c in result.classifications}
        assert types == {"email", "name", "phone"}
