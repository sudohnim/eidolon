"""Open state and city registers: the query, the match and a failed register."""

import httpx
import pytest

from eidolon.core.registry import state_registers_input
from eidolon.core.state import ScanState
from eidolon.pipeline.classify import intake_node
from eidolon.sources import state_registers as sr
from eidolon.sources.base import collect

ROWS = {
    "e9ss-239a": [
        {
            "flng_ent_first_name": "Jane A",
            "flng_ent_last_name": "O'Neil",
            "flng_ent_add1": "1 Oak St",
            "flng_ent_city": "Astoria",
            "flng_ent_state": "NY",
            "flng_ent_zip": "111022345",
            "sched_date": f"{year}-01-02T00:00:00",
            "emp_occupation": "NURSE",
            "employer": "ACME",
        }
        for year in (2025, 2021)
    ],
    "rwbv-mz6z": [
        {"commission_holder_name": "JANE MCO'NEIL", "term_issue_date": "2025"},
        {"commission_holder_name": "JANE O'NEIL", "term_issue_date": "2024"},
    ],
    "yg7h-zjbf": [
        {"license_holder_name": "ONEIL JANE B", "license_expiration_date": "2027"},
        {"license_holder_name": "O'NEIL JANET", "license_expiration_date": "2027"},
    ],
}


@pytest.fixture
def scan(monkeypatch):
    monkeypatch.setenv("TEST_MODE", "false")

    def run(broken=()):
        def answer(request):
            dataset = request.url.path.split("/")[-1].removesuffix(".json")
            assert "O''NEIL" in request.url.params["$where"]
            if dataset in broken or "all" in broken:
                return httpx.Response(400)
            return httpx.Response(200, json=ROWS.get(dataset, []))

        transport = httpx.MockTransport(answer)
        monkeypatch.setattr(sr, "client", lambda **_: httpx.Client(transport=transport))
        inp = sr.StateRegistersInput(name="Jane B O'Neil", city="Queens", state="NY")
        return collect(sr.StateRegisters(), inp)

    return run


def test_entries_group_by_address_and_other_names_are_dropped(scan):
    result = scan()
    near, *far = result.findings
    assert near.address == "1 Oak St, Astoria, NY 11102"
    assert (near.years, near.jobs) == ("2021-2025", ["Nurse at Acme"])
    assert near.confidence.value == "possible"
    assert [f.person for f in far] == ["JANE O'NEIL", "ONEIL JANE B"]
    assert {f.confidence.value for f in far} == {"unverified"}
    assert not result.detail


def test_a_failed_register_is_not_a_clean_result(scan):
    assert "notaries failed" in scan(broken=("rwbv-mz6z",)).detail
    assert scan(broken=("all",)).status == "error"


@pytest.mark.parametrize("place, runs", [("New York", True), ("TX", False)])
def test_only_states_with_a_register_are_searched(place, runs):
    state = intake_node(ScanState(raw_input=f"name:Jane Doe\nstate:{place}"))
    assert bool(state_registers_input(state)) is runs
