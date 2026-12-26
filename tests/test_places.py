"""A state of the USA has one form, and another region is not a state."""

import pytest

from eidolon.core.request import ScanRequest
from eidolon.sources.base import collect
from eidolon.sources.broker_scan import BrokerScan
from eidolon.sources.courtlistener import CourtListener
from eidolon.sources.fec import Fec
from eidolon.sources.inputs import NameInput
from eidolon.sources.state_registers import StateRegisters


@pytest.mark.parametrize(
    "given, kept",
    [
        (" ca ", "CA"),
        ("California", "CA"),
        ("N.Y.", "NY"),
        ("new\nyork state", "NY"),
        ("Washington, D.C.", "DC"),
        ("Puerto Rico", "PR"),
        ("Ontario", "Ontario"),
        ("BC", "BC"),
        ("New South Wales", "New South Wales"),
    ],
)
def test_a_state_has_one_form(given, kept):
    assert ScanRequest(name="Jane Doe", state=given).state == kept


@pytest.mark.parametrize(
    "given, meant",
    [
        ("Missisipi", "Mississippi"),
        ("Virgina", "Virginia"),
        ("Calif.", "California"),
        ("North", "North Carolina or North Dakota"),
    ],
)
def test_a_typo_gives_the_name_of_the_state(given, meant):
    with pytest.raises(ValueError, match=f"Do you mean {meant}?"):
        ScanRequest(name="Jane Doe", state=given)


@pytest.mark.parametrize("tool", [BrokerScan, CourtListener, Fec, StateRegisters])
def test_a_source_of_the_usa_does_not_search_another_country(tool, monkeypatch):
    monkeypatch.setenv("TEST_MODE", "false")
    for key in ("APIFY_API_TOKEN", "APIFY_ACTOR_ID", "SCRAPFLY_API_KEY"):
        monkeypatch.setenv(key, "x")
    monkeypatch.setenv("COURTLISTENER_API_TOKEN", "x")
    result = collect(tool(), NameInput(name="Jane Doe", state="Ontario"))
    assert (result.status, result.findings) == ("skipped", [])
    assert "Ontario" in (result.detail or "")
