"""No report and no tool shows a street."""

import json
import re
from types import SimpleNamespace

import pytest

from eidolon import fix, optout
from eidolon.app import runner
from eidolon.core import repository
from eidolon.core.findings import BrokerExposure, BrokerRecord, PersonRecord
from eidolon.core.request import ScanRequest
from eidolon.core.state import ScanState
from eidolon.core.streets import hider, home, is_street, label, resolve, streets
from eidolon.mcp import server
from eidolon.report import dossier_lines, render

HOME = "12-34 31st Ave Apt 2, Astoria, NY 11101"
#: the streets of the fixtures
FOUND = re.compile(r"\b(31st|main st|oak ave|elm st|example st)\b", re.I)
PERSON = ScanRequest(
    email="testuser@example.com",
    username="testuser",
    phone="+14155552671",
    name="Test User",
    city="San Francisco",
    state="CA",
    hide=["address", "phone"],
)


def state_with(*addresses, links=()):
    findings = [PersonRecord(dedup_key=a, address=a) for a in addresses]
    records = [BrokerRecord(name="Jane", url=x) for x in links]
    page = BrokerExposure(dedup_key="p", domain="nuwber.com", records=records)
    return ScanState(findings=[*findings, page])


def test_no_report_and_no_tool_shows_a_street(capsys, monkeypatch):
    result = runner.run_scan(PERSON)
    state = repository.load(result.scan_id)
    assert len(streets(state)) > 3
    plan = server.get_plan(result.scan_id)
    outputs = [
        result.model_dump_json(),
        json.dumps(plan),
        json.dumps(server.next_step(result.scan_id)),
        json.dumps(server.scan_status(result.scan_id)),
        server.get_report(result.scan_id),
        server.get_report(result.scan_id, "json"),
        server.reveal_credentials(result.scan_id),
        render(state),
        "\n".join(dossier_lines(state)),
    ]
    monkeypatch.setattr("builtins.input", lambda _: "l")
    fix.main(["fix", "--all"])
    optout.run(state, lambda question, answers: "l" if "l" in answers else "n")
    fix.main(["report", result.scan_id, "--format", "json"])
    for text in [*outputs, capsys.readouterr().out]:
        assert not FOUND.findall(text)
    # the results on the disk keep it, so that later scans can compare
    assert FOUND.search(repository.scan_path(result.scan_id).read_text())


def test_the_user_answers_with_the_mark_or_with_their_own_street():
    scan_id = runner.run_scan(PERSON).scan_id
    leaks = server.get_plan(scan_id)["leaks"]
    values = [
        v
        for x in leaks
        if x["status"] == "undecided"
        for v in x["fix"]["inputs"]["values"]
    ]
    mark = next(v for v in values if "(address " in v)
    server.update_plan(scan_id, not_mine=[mark])
    [address] = repository.load(scan_id).not_mine
    assert is_street(address) and label(address) == mark
    server.update_plan(scan_id, mine=[address.upper()])
    assert repository.load(scan_id).mine == [address]
    with pytest.raises(ValueError, match="no result has this address"):
        server.update_plan(scan_id, mine=["77 Nowhere Rd, Reno, NV"])


@pytest.mark.parametrize(
    "address, town",
    [
        (HOME, "Astoria, NY"),
        ("456 Oak Ave, Oakland, CA, 94601, US", "Oakland, CA"),
        ("123 Main St, San Francisco CA 94102", "San Francisco, CA"),
        ("PO BOX 12, Reno, NV 89501-1234", "Reno, NV"),
        ("12 Oak St Albany NY 12207", "NY"),
        ("12 Oak St", "Unknown place"),
    ],
)
def test_an_address_becomes_its_town(address, town):
    shown = label(address)
    assert shown.startswith(f"{town} (address ")
    assert hider(state_with(address))(f"Voters: {address}.") == f"Voters: {shown}."


@pytest.mark.parametrize(
    "address, parts",
    [
        ("12-34 N 31st Ave Apt 4, Astoria, NY 11102", ("1234", "31st", "11102")),
        ("12 Oak St, Albany, NY", ("12", "oak", "albany")),
        ("12B Oak St, Albany, NY", ("12b", "oak", "albany")),
        ("PO Box 12, Albany, NY 12207", None),
        ("P.O. Box 12, Albany, NY 12207", None),
        ("N65 County Road 12, Fond du Lac, WI", None),
        ("Main Street, Reno, NV", None),
        ("12 Oak St", None),
    ],
)
def test_a_street_and_its_parts(address, parts):
    assert is_street(address) and home(address) == parts


@pytest.mark.parametrize(
    "text",
    [
        "Reno, NV",
        "St. Paul, MN",
        "Federal Way, WA",
        "Port St Lucie, FL 34952",
        "US, san diego ca us 92115",
        "us, ca, 803, los angeles, 90013",
        "jane92@b.com",
        "192.168.0.1",
        "94102",
        "",
    ],
)
def test_a_town_an_email_and_a_number_stay(text):
    assert not is_street(text) and not home(text)
    assert hider(state_with(HOME, text))(text) == text


def test_a_street_in_the_text_or_the_link_of_a_page_goes_too():
    hide = hider(state_with(HOME))
    assert hide("sold 9 Fir Lane, Unit 4 in 2019") == "sold (street hidden) in 2019"
    assert hide("(https://a.com/p/12-34-31st-ave-apt-2) 5") == "(https://a.com) 5"
    assert hide("https://a.com/p/12-34") == "https://a.com/p/12-34"
    assert hide({"12-34 31ST AVE APT 2": 1}) == {label(HOME): 1}


@pytest.mark.parametrize(
    "typed, same",
    [
        ("12-34 31st ave apt 2, astoria", True),
        ("1234 31st Ave Apt 2", True),
        ("12-34 31st Ave Apt 2, Reno, NV", False),
        ("12-34 31st Ave", False),
        ("12-34 32nd Ave Apt 2", False),
    ],
)
def test_a_typed_street_matches_or_not(typed, same):
    assert resolve(state_with(HOME), typed) == ([HOME] if same else [])
    assert resolve(state_with(HOME), label(HOME)) == [HOME]


def test_an_employer_or_a_link_stays_an_answer():
    for value in ("Acme Bank", "https://a.com/12-oak-st"):
        assert resolve(state_with(HOME), value) == [value]


def test_a_page_with_a_street_in_its_link_has_the_name_of_its_site():
    from eidolon.app.optouts import _page

    pages = [SimpleNamespace(page="https://nuwber.com/12-oak-st-reno")]
    state = state_with("12 Oak St, Reno, NV")
    assert _page(state, pages, "https://nuwber.com") is pages[0]
