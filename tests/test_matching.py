"""A result counts only when more than the name matches."""

import pytest

from eidolon.analysis.facts import score_parts
from eidolon.core.findings import Account
from eidolon.core.runner import build_raw_input
from eidolon.core.state import ScanState
from eidolon.pipeline.classify import intake_node
from eidolon.pipeline.matching import match_node
from eidolon.report.builders import build_report_model
from eidolon.sources.broker_scan import _STATE_ABBREVS
from eidolon.sources.places import places_in


@pytest.fixture(autouse=True)
def output(tmp_path, monkeypatch):
    monkeypatch.setenv("RESULTS_OUTPUT_PATH", str(tmp_path))


def account(site="Site", confidence="unverified", **profile) -> Account:
    return Account(
        dedup_key=site,
        title=site,
        platform=site,
        url=f"https://{site.lower()}.com/janedoe",
        selector="janedoe",
        confidence=confidence,
        payload={"profile": {"fullname": "Jane Doe", **profile}},
    )


def match(*accounts, **facts) -> ScanState:
    target = {"name": "Jane Doe", "city": "Queens", "state": "NY", **facts}
    state = intake_node(ScanState(raw_input=build_raw_input(**target)))
    return match_node(state.model_copy(update={"findings": list(accounts)}))


def level(state: ScanState) -> str:
    return state.findings[0].confidence.value


def groups(state: ScanState) -> dict[str, list[str]]:
    return {g.title: g.items for g in build_report_model(state).known_groups}


def test_the_same_name_alone_gives_no_points():
    state = match(account("Telegram"))
    assert level(state) == "unverified" and score_parts(state) == []
    _, line = groups(state)["Same Name, but Nothing Else Matches"]
    assert line == "Telegram: https://telegram.com/janedoe"


@pytest.mark.parametrize(
    "profile, expected",
    [
        ({"location": "Astoria, NY"}, "possible"),
        ({"location": "nyc"}, "possible"),
        ({"bio": "Nurse in New York"}, "possible"),
        # a place without the name fits millions of people
        ({"fullname": "Pat Roe", "location": "Queens, NY"}, "unverified"),
        ({"location": "Boston"}, "unverified"),
    ],
)
def test_the_name_and_the_place_together_count(profile, expected):
    assert level(match(account(**profile))) == expected


@pytest.mark.parametrize(
    "text, other",
    [
        ("Jane Doe. Boston, MA. Banker", "place Boston, MA"),
        ("Lives in Ohio", "place Ohio"),
        ("Queens, then Boston, MA", ""),
        ("Boston, MA. Before that, Queens", ""),
        ("Jane Doe, MD", ""),
        ("Studied at University of Washington", ""),
        ("Works at Boston Consulting", ""),
    ],
)
def test_the_first_place_on_a_page_decides(text, other):
    state = match(account("Website", page=text))
    assert state.findings[0].payload.get("other_person", "") == other
    assert ("Probably Other People" in groups(state)) == bool(other)


def test_a_city_or_a_country_alone_counts_in_a_location_field_only():
    find = [w for _, w, _ in places_in("Hanoi, Vietnam", _STATE_ABBREVS, alone=True)]
    assert find == ["Hanoi", "Vietnam"]
    assert places_in("Hanoi, Vietnam", _STATE_ABBREVS) == []
    west = places_in("West Virginia", _STATE_ABBREVS)
    assert [code for *_, code in west] == ["wv"]


def test_a_link_on_a_proven_profile_counts():
    own = account("Own", "confirmed", website="https://site.com/janedoe")
    state = match(account(), own)
    assert level(state) == "probable"
    assert "a link on your Own profile" in state.findings[0].payload["matches"]
    # anyone can link to someone else
    fan = account(website="https://own.com/janedoe")
    assert level(match(fan, account("Own", "confirmed"))) == "unverified"


def test_the_report_says_what_matches():
    state = match(account(location="Queens, NY"))
    (item,) = groups(state)["Accounts That May Be Yours"]
    assert "Matches you: name, your area (Queens)." in item


def test_a_second_run_changes_nothing():
    state = match(account(location="Queens"), account("B", location="Boston"))
    assert match_node(state) == state
