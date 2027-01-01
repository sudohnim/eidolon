"""What changed since the previous scan."""

from datetime import datetime, timedelta, timezone

import pytest

from eidolon.core import subjects
from eidolon.core.findings import Breach, Confidence, Finding, Severity
from eidolon.core.monitoring import apply_temporal, previous_findings
from eidolon.core.request import ScanRequest
from eidolon.core.state import ScanDiff, ScanState, SourceResult
from eidolon.pipeline.intake import intake
from eidolon.pipeline.steps import monitoring_node, save_node


def _breach(name: str, first_seen: datetime | None = None) -> Breach:
    return Breach(
        dedup_key=f"breach:{name}",
        title=name,
        severity=Severity.HIGH,
        confidence=Confidence.CONFIRMED,
        first_seen=first_seen,
    )


class TestDiff:
    def test_first_scan_is_not_a_comparison(self):
        """No prior scan must read as 'not compared', never as 'nothing changed'."""
        d = apply_temporal([], [_breach("A")])
        assert d.compared is False
        assert d.new_findings == [] and d.resolved_findings == []

    def test_new_and_resolved_are_reported(self):
        prev = [_breach("A"), _breach("B")]
        cur = [_breach("B"), _breach("C")]
        d = apply_temporal(prev, cur)
        assert d.compared is True
        assert d.new_findings == ["C"]  # appeared
        assert d.resolved_findings == ["A"]  # gone
        assert d.unchanged_count == 1  # B

    def test_first_seen_is_carried_forward(self):
        """The age of an exposure is the number an analyst wants - a fact seen
        before keeps its original first_seen, not today's date."""
        old = datetime.now(timezone.utc) - timedelta(days=90)
        prev = [_breach("A", first_seen=old)]
        cur = [_breach("A")]
        apply_temporal(prev, cur)
        assert cur[0].first_seen == old
        assert cur[0].last_seen is not None and cur[0].last_seen > old

    def test_new_finding_gets_first_seen_now(self):
        cur = [_breach("New")]
        apply_temporal([_breach("Other")], cur)
        assert cur[0].first_seen == cur[0].last_seen

    def test_previous_findings_is_safe_without_history(self):
        assert previous_findings({}) == []
        odd = {"findings": [{"severity": "of an old version"}, _breach("A")]}
        assert [f.title for f in previous_findings(odd)] == ["A"]


class TestReportWithChanges:
    def test_the_report_shows_the_changes(self):
        from eidolon.report import build_report_model, render_markdown

        state = ScanState(
            findings=[_breach("NewCorp")],
            diff=ScanDiff(
                compared=True,
                new_findings=["NewCorp"],
                resolved_findings=["OldCorp"],
                unchanged_count=3,
            ),
        )
        model = build_report_model(state)
        assert model.changes is not None

        md = render_markdown(model)
        assert "## What Changed Since Last Scan" in md
        assert "NewCorp" in md and "OldCorp" in md


def test_a_source_that_did_not_finish_resolves_nothing():
    gone = _breach("A").model_copy(update={"sources": ["hibp"]})
    kept = _breach("B").model_copy(update={"sources": ["xposedornot"]})

    d = apply_temporal([gone, kept], [], finished={"xposedornot"})
    assert d.resolved_findings == ["B"]
    assert [f.title for f in d.unchecked_findings] == ["A"]


def test_an_unchecked_finding_is_not_new_in_the_next_scan():
    lost = _breach("A").model_copy(update={"data_classes": ["Passwords"]})
    diff = ScanDiff(compared=True, unchecked_findings=[lost])
    old = ScanState(diff=diff).model_dump(mode="json")
    prior = previous_findings(old)
    assert prior == [lost]
    assert apply_temporal(prior, [_breach("A")]).new_findings == []


def scan(*breaches, **request):
    state = intake(ScanRequest(**request))
    runs = {"hibp": SourceResult(name="hibp")}
    found = [
        _breach(name).model_copy(update={"selector": by, "sources": ["hibp"]})
        for name, by in breaches
    ]
    return save_node(
        monitoring_node(state.model_copy(update={"findings": found, "results": runs}))
    )


def test_a_namesake_in_another_state_is_not_compared(tmp_path, monkeypatch):
    monkeypatch.setenv("RESULTS_OUTPUT_PATH", str(tmp_path))
    scan(("A", "Jane Doe"), name="Jane Doe", state="NY")
    assert scan(name="Jane Doe", state="CA").diff.compared is False
    again = scan(("B", "Jane Doe"), name="Jane Doe", state="NY")
    assert (again.diff.new_findings, again.diff.resolved_findings) == (["B"], ["A"])


@pytest.mark.parametrize(
    "request_, gone",
    [
        ({"email": "a@b.com", "username": "janed"}, ["A", "B", "C"]),
        ({"email": "a@b.com"}, ["A"]),
        ({"username": "janed", "email": "a@b.com", "state": "NY"}, ["A", "B"]),
    ],
)
def test_an_identifier_that_is_not_searched_resolves_nothing(
    tmp_path, monkeypatch, request_, gone
):
    monkeypatch.setenv("RESULTS_OUTPUT_PATH", str(tmp_path))
    name = {"name": "Jane Doe"}
    found = [("A", "a@b.com"), ("B", "janed"), ("C", "Jane Doe")]
    scan(*found, email="a@b.com", username="janed", **name)
    named = name if len(request_) > 1 else {}
    assert scan(**request_, **named).diff.resolved_findings == gone


def test_a_lead_of_the_last_scan_that_is_not_searched_now_resolves_nothing():
    old = {"selectors": [{"value": "JaneD92", "origin": "derived"}]}
    now = intake(ScanRequest(email="a@b.com"))
    assert subjects.not_searched(old, now) == {"janed92"}


def test_a_new_unverified_profile_is_no_news():
    old = Finding(dedup_key="a", title="a")
    new = [
        Finding(dedup_key=c, title=c, confidence=c) for c in ("unverified", "possible")
    ]
    assert apply_temporal([old], [old, *new]).new_findings == ["possible"]
