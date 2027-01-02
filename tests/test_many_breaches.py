"""An address in many breaches must give a list that a person can use."""

import httpx
import pytest

from eidolon.core.findings import Breach
from eidolon.core.state import ScanState
from eidolon.sources import stealer
from eidolon.sources.inputs import EmailInput
from eidolon.sources.stealer import Stealer


def _state(count: int) -> ScanState:
    state = ScanState()
    state.findings = [
        Breach(
            dedup_key=f"b{n}",
            title=f"Site{n}",
            data_classes=["Passwords"],
            breach_date=str(2000 + n),
        )
        for n in range(count)
    ]
    return state


def test_stealer_keeps_a_plus_in_the_address(real, monkeypatch: pytest.MonkeyPatch):
    asked = []

    def answer(request: httpx.Request) -> httpx.Response:
        asked.append(request.url.params["email"])
        return httpx.Response(200, json={"stealers": []})

    monkeypatch.setattr(
        stealer,
        "client",
        lambda **_: httpx.Client(transport=httpx.MockTransport(answer)),
    )
    assert not Stealer().run(EmailInput(email="jane+shop@example.com")).logs
    assert asked == ["jane+shop@example.com"]
