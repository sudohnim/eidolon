"""Pivots search on the new value, with the sources that take its type."""

from eidolon.core.findings import Account, Confidence, Credential
from eidolon.core.request import ScanRequest
from eidolon.core.state import ScanState, SourceResult
from eidolon.pipeline import schedule
from eidolon.pipeline.correlate import new_pivots, pivot_selector
from eidolon.report import build_report_model, render_markdown
from tests.invented import intake


def _scan(*credentials: Credential) -> ScanState:
    state = intake(ScanRequest(email="jane@b.com"))
    return state.model_copy(update={"findings": list(credentials)})


def _leak(**fields) -> Credential:
    return Credential(dedup_key=str(fields), **{"email": "jane@b.com", **fields})


def test_username_pivot_searches_the_leaked_username(monkeypatch):
    """Maigret gets only the username that the user gave."""
    searched = []

    def fake_collect(tool, inp):
        searched.append((tool.name, inp.username))
        hit = Account(
            dedup_key="account:x",
            platform="X",
            confidence=Confidence.CONFIRMED,
            selector=inp.username,
        )
        return SourceResult(name=tool.name, findings=[hit])

    monkeypatch.setattr(schedule, "collect", fake_collect)
    monkeypatch.setattr(schedule._Schedule, "start_ready", lambda self: None)
    out = schedule.scan_node(_scan(_leak(username="janed92")))

    assert sorted(searched) == [
        ("github", "janed92"),
        ("stealer_username", "janed92"),
        ("username_apis", "janed92"),
    ]
    assert out.correlation_runs[0].value == "janed92"
    # a hit is never more certain than the pivot that found it
    assert out.findings_of(Account)[0].confidence == Confidence.PROBABLE


def test_phone_pivots_come_from_the_targets_records_only():
    state = _scan(
        _leak(phone="+14155550123"), _leak(email="other@b.com", phone="+14155550199")
    )
    assert [(p.type, p.value) for p in new_pivots(state, set())] == [
        ("phone", "+14155550123")
    ]


def test_a_leak_of_the_old_name_of_gmail_is_the_targets():
    state = intake(ScanRequest(email="jane.b@gmail.com"))
    leak = _leak(email="janeb@googlemail.com", phone="+14155550123")
    state = state.model_copy(update={"findings": [leak]})
    assert ("phone", "+14155550123") in {
        (p.type, p.value) for p in new_pivots(state, set())
    }


def test_a_scan_follows_at_most_three_usernames():
    state = _scan(*(_leak(username=f"janed{n}") for n in range(5)))
    first = new_pivots(state, {"janed0"})
    assert [p.value for p in first] == ["janed1", "janed2", "janed3"]
    selectors = [*state.selectors, *map(pivot_selector, first)]
    assert new_pivots(state.model_copy(update={"selectors": selectors}), set()) == []


def test_a_follow_up_search_that_fails_is_a_failed_source(monkeypatch):
    def fail(tool, inp):
        if tool.name == "username_apis":
            raise RuntimeError
        return SourceResult(name=tool.name)

    monkeypatch.setattr(schedule, "collect", fail)
    monkeypatch.setattr(schedule._Schedule, "start_ready", lambda self: None)
    out = schedule.scan_node(_scan(_leak(username="janed92")))
    assert out.failed_sources() == [
        "username_apis for janed92: FAILED. The result is unknown. "
        "Reason: username_apis raised: RuntimeError"
    ]
    assert out.unfinished() == {"username_apis"}
    report = render_markdown(build_report_model(out))
    assert "no answer for janed92 (username_apis raised: RuntimeError)" in report
