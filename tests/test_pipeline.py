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
os.environ["RESULTS_OUTPUT_PATH"] = "/tmp/osint_test_output/"
os.environ["AI_PLATFORMS"] = "claude,chatgpt,gemini,grok"

from eidolon.core import repository
from eidolon.core.request import ScanRequest
from eidolon.core.runner import scan_person
from eidolon.core.state import AnalysisResult


@pytest.fixture(autouse=True)
def cleanup_output():
    yield
    out = Path("/tmp/osint_test_output")
    if out.exists():
        shutil.rmtree(out)


class TestFullPipeline:
    def test_classifications_populated(self):
        result = scan_person(ScanRequest(email="test@example.com"))
        classifications = result.classifications
        assert len(classifications) == 1
        assert classifications[0].type == "email"

    def test_results_envelope_present(self):
        result = scan_person(ScanRequest(email="test@example.com"))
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
        result = scan_person(ScanRequest(email="test@example.com"))
        findings = result.findings
        assert findings
        kinds = {f.kind for f in findings}
        assert "breach" in kinds and "credential" in kinds

    def test_mitre_techniques_present(self):
        result = scan_person(ScanRequest(email="test@example.com"))
        techniques = result.mitre_techniques
        assert techniques  # the fixture scan has infostealer + password signals
        assert all(t.technique_id.startswith("T") for t in techniques)

    def test_analysis_result_present(self):
        result = scan_person(ScanRequest(email="test@example.com"))
        assert result.analysis_result is not None

    def test_analysis_result_validates(self):
        result = scan_person(ScanRequest(email="test@example.com"))
        analysis = AnalysisResult(**result.analysis_result)
        assert 0 <= analysis.overall_risk_score <= 100
        assert analysis.overall_risk_level in ("high", "medium", "low")

    def test_the_scan_is_saved(self):
        result = scan_person(ScanRequest(email="test@example.com"))
        assert repository.scan_path(result.run_id)

    def test_name_input_classifies_correctly(self):
        result = scan_person(ScanRequest(name="John Doe", state="CA"))
        assert result.classifications[0].type == "name"

    def test_multiple_inputs_all_classified(self):
        result = scan_person(
            ScanRequest(email="test@example.com", name="John Doe", phone="+15551234567")
        )
        assert len(result.classifications) == 3
        types = {c.type for c in result.classifications}
        assert types == {"email", "name", "phone"}
