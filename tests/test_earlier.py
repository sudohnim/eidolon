"""A failed source keeps its last known results."""

import json
from datetime import datetime, timedelta, timezone

import pytest

from eidolon.core.findings import Credential, PersonRecord, Provenance
from eidolon.core.request import ScanRequest
from eidolon.core.state import SourceResult
from eidolon.pipeline.earlier import carry_node
from eidolon.pipeline.intake import intake
from eidolon.report.builders import build_report_model

JANE = ScanRequest(name="Jane Doe", city="Queens", state="NY")


def came_from(source, days=1):
    date = datetime.now(timezone.utc) - timedelta(days=days)
    return Provenance(source=source, retrieved_at=date)


def scan(request=JANE, status="error"):
    state = intake(request)
    results = {"fec": SourceResult(name="fec", status=status)}
    return carry_node(state.model_copy(update={"results": results}))


@pytest.fixture(autouse=True)
def earlier(tmp_path, monkeypatch):
    monkeypatch.setenv("RESULTS_OUTPUT_PATH", str(tmp_path))
    old = intake(JANE)
    findings = [
        PersonRecord(dedup_key="a", address="1 Oak St", provenance=came_from("fec")),
        PersonRecord(dedup_key="b", provenance=came_from("fec", days=60)),
        PersonRecord(dedup_key="c", provenance=came_from("state_registers")),
        Credential(dedup_key="d", provenance=came_from("fec")),
    ]
    data = old.model_copy(update={"findings": findings}).model_dump(mode="json")
    (tmp_path / f"x_{old.run_id}.json").write_text(json.dumps(data))


def test_a_failed_source_keeps_its_recent_results():
    state = scan()
    [record] = state.findings
    assert isinstance(record, PersonRecord) and record.address == "1 Oak St"
    [row] = build_report_model(state).coverage.skipped
    assert row.summary.startswith("FAILED. This report uses its results from 20")


def test_a_source_that_ran_and_another_person_get_nothing():
    assert scan(status="ok").findings == []
    assert scan(JANE.model_copy(update={"city": "Buffalo"})).findings == []
