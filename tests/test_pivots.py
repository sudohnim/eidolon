"""Pivots search on the new value, with the sources that take its type."""

from eidolon.core.findings import Account, Confidence, Credential
from eidolon.core.state import ScanState, SourceResult
from eidolon.pipeline import correlate
from eidolon.pipeline.classify import intake_node


def _scan(*credentials: Credential) -> ScanState:
    state = intake_node(ScanState(raw_input="email:jane@b.com"))
    return state.model_copy(update={"findings": list(credentials)})


def _leak(**fields) -> Credential:
    return Credential(dedup_key=str(fields), **{"email": "jane@b.com", **fields})


def test_username_pivot_searches_the_leaked_username(monkeypatch):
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

    monkeypatch.setattr(correlate, "collect", fake_collect)
    state = _scan(_leak(username="janed92"))
    plan = correlate._extract_deterministic_pivots(state)
    out = correlate.correlation_execute_node(
        state.model_copy(update={"correlation_plan": plan})
    )

    assert sorted(searched) == [
        ("github", "janed92"),
        ("maigret", "janed92"),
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
    plan = correlate._extract_deterministic_pivots(state)
    assert [(p["type"], p["value"]) for p in plan] == [("phone", "+14155550123")]
