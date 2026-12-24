"""An address in many breaches must give a list that a person can use."""

from datetime import date

import httpx
import pytest

from eidolon.analysis.facts import _state_what_is_known
from eidolon.analysis.remediation import _build_deterministic_remediation
from eidolon.core.findings import Breach
from eidolon.core.state import ScanState
from eidolon.report.builders import _first
from eidolon.report.pdf_layout import _keep
from eidolon.sources import stealer
from eidolon.sources.stealer import Stealer, StealerInput


def _state(count: int) -> ScanState:
    state = ScanState(raw_input="x@example.com")
    state.findings = [
        Breach(
            dedup_key=f"b{n}",
            title=f"Site{n}",
            data_classes=["Passwords"],
            breach_date=date(2000 + n, 1, 1),
        )
        for n in range(count)
    ]
    return state


def test_the_newest_breaches_come_first_and_the_rest_is_one_item():
    items = _build_deterministic_remediation(_state(13))["change_passwords"]
    assert items[0] == "Change your password for Site12 (2012)"
    assert len(items) == 11
    assert items[-1].startswith("Change the password on 3 more sites")
    assert items[-1].endswith("Site2, Site1, Site0")
    known = _state_what_is_known(_state(3))
    assert known["breach_history"][0] == "Site2 (2002): passwords"


def test_a_long_list_flows_over_the_pages_and_a_short_one_stays_together():
    assert _keep(["x"] * 9) == ["x"] * 9
    assert len(_keep(["x"] * 8)) == 1


def test_first_never_hides_a_single_item():
    assert _first("abc", 2, "{} more") == ["a", "b", "c"]
    assert _first("abcd", 2, "{} more") == ["a", "b", "2 more"]


def test_stealer_keeps_a_plus_in_the_address(monkeypatch: pytest.MonkeyPatch):
    asked = []

    def answer(request: httpx.Request) -> httpx.Response:
        asked.append(request.url.params["email"])
        return httpx.Response(200, json={"stealers": []})

    monkeypatch.setenv("TEST_MODE", "false")
    monkeypatch.setattr(
        stealer,
        "client",
        lambda **_: httpx.Client(transport=httpx.MockTransport(answer)),
    )
    assert not Stealer().run(StealerInput(email="jane+shop@example.com")).found
    assert asked == ["jane+shop@example.com"]


def test_a_computer_with_the_username_is_not_called_yours(monkeypatch):
    from eidolon.core.findings import InfostealerLog
    from eidolon.core.state import ScanState
    from eidolon.report import build_report_model
    from eidolon.sources.stealer import StealerUsername

    log = {
        "stealer_family": "Lumma",
        "date_compromised": "2025-03-01T00:00:00.000Z",
        "operating_system": "Windows 11",
        "total_user_services": 12,
    }

    def answer(request: httpx.Request) -> httpx.Response:
        assert request.url.path.endswith("/search-by-username")
        assert dict(request.url.params) == {"username": "patdoe"}
        return httpx.Response(200, json={"stealers": [log]})

    monkeypatch.setenv("TEST_MODE", "false")
    monkeypatch.setattr(
        stealer,
        "client",
        lambda **_: httpx.Client(transport=httpx.MockTransport(answer)),
    )
    out = StealerUsername().run(StealerInput(username="patdoe"))
    assert out.malware_families == ["Lumma"]
    state = ScanState(raw_input="patdoe", findings=StealerUsername().to_findings(out))
    assert not state.findings_of(InfostealerLog)
    groups = {g.title: g.items for g in build_report_model(state).known_groups}
    first, note = groups["Infected Computers With This Username"]
    assert first == "Windows 11, 2025-03-01: 12 saved logins"
    assert "can belong to another person" in note
