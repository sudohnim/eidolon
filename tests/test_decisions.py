"""The user marks a result as theirs or not, and later scans remember it."""

import pytest

from eidolon.analysis.summary import analyze
from eidolon.app.runner import decide
from eidolon.core import repository
from eidolon.core.findings import (
    Account,
    BrokerExposure,
    BrokerRecord,
    Confidence,
    PersonRecord,
)
from eidolon.core.request import ScanRequest, decision_key
from eidolon.core.state import Selector
from eidolon.pipeline.correlate import new_pivots
from eidolon.pipeline.decisions import decision_node
from eidolon.pipeline.intake import intake
from eidolon.pipeline.steps import judge_node, save_node
from eidolon.report.builders import build_report_model

PROFILE = "https://www.github.com/jane.doe"
ADDRESS = "1 Oak St, Astoria, NY 11102"


@pytest.fixture(autouse=True)
def output(tmp_path, monkeypatch):
    monkeypatch.setenv("RESULTS_OUTPUT_PATH", str(tmp_path))
    return tmp_path


def scan(city="Queens", **decisions):
    state = intake(ScanRequest(name="Jane Doe", city=city, state="NY", **decisions))
    found = [
        Account(dedup_key="a", platform="GitHub", url=PROFILE),
        Account(dedup_key="b", platform="X", url="https://x.com/jane-doe"),
        PersonRecord(dedup_key="c", address=ADDRESS, confidence=Confidence.POSSIBLE),
    ]
    return decision_node(state.model_copy(update={"findings": found}))


def test_a_result_that_is_not_the_targets_is_removed():
    state = scan(not_mine=["github.com", "https://github.com/jane.doe/", ADDRESS])
    assert [f.dedup_key for f in state.findings] == ["b"]
    # another handle on the same letters stays
    assert len(scan("Reno", not_mine=["https://x.com/jane.doe"]).findings) == 3


def test_a_result_that_is_the_targets_is_confirmed_and_searched():
    state = scan(mine=["https://github.com/jane.doe", ADDRESS.lower()])
    assert [f.confidence.value for f in state.findings] == [
        "confirmed",
        "possible",
        "confirmed",
    ]
    [group] = [
        g for g in build_report_model(state).known_groups if "Records" in g.title
    ]
    assert group.items[0].endswith("Confirmed by you.") and len(group.items) == 1
    [risk] = analyze(state).top_risks
    assert "if this record is yours" not in risk


def test_a_profile_that_the_scan_did_not_find_is_added():
    state = scan(mine=["https://www.linkedin.com/in/janed92"])
    added = state.findings[-1]
    assert (added.platform, added.confidence.value) == ("linkedin.com", "confirmed")
    [pivot] = new_pivots(state, set())
    assert (pivot.type, pivot.value) == ("username", "janed92")


@pytest.mark.parametrize(
    "page",
    [
        "https://www.spokeo.com/Jane-Doe/New-York/Queens",
        "https://www.usphonebook.com/jane-doe/UwQzMxIDN1YTN20yR",
    ],
)
def test_a_people_search_page_gives_no_username(page):
    state = scan(mine=[page])
    assert state.findings[-1].confidence == Confidence.CONFIRMED
    assert new_pivots(state, set()) == []


def test_later_scans_of_the_same_person_remember():
    scan(mine=[PROFILE], not_mine=[ADDRESS])
    again = scan()
    assert (again.mine, again.not_mine) == ([PROFILE], [ADDRESS])
    # the newest word of the user counts
    changed = scan(not_mine=[PROFILE])
    assert (changed.mine, changed.not_mine) == ([], [ADDRESS, PROFILE])
    # a namesake in another city is another person
    assert scan(city="Buffalo").mine == []


@pytest.mark.parametrize("bad", ["", "x\nemail:a@b.com", "y" * 301])
def test_a_decision_cannot_add_other_input(bad):
    with pytest.raises(ValueError):
        ScanRequest(name="Jane Doe", state="NY", mine=[bad])


def test_a_confirmed_profile_raises_the_same_username_on_other_sites():
    sel = Selector(kind="other", value="janed", origin="derived")
    assert sel.confidence == Confidence.UNVERIFIED

    def account(site, **profile):
        return Account(
            dedup_key=site,
            platform=site,
            url=f"https://{site}/janed",
            selector="janed",
            payload={"profile": profile} if profile else {},
        )

    state = scan(mine=["https://a.com/janed"]).model_copy(
        update={
            "selectors": [
                *scan().selectors,
                sel,
            ],
            "findings": [
                account("a.com", github="janed92", email="jane@b.com"),
                account("b.com"),
                account("c.com", country="Vietnam"),
            ],
        }
    )
    out = decision_node(state)
    assert {f.platform: f.confidence.value for f in out.findings} == {
        "a.com": "confirmed",
        "b.com": "possible",
        "c.com": "unverified",
    }
    pivots = {(p.type, p.value) for p in new_pivots(out, set())}
    assert pivots == {("email", "jane@b.com"), ("username", "janed92")}


def test_a_link_without_https_is_the_same_link():
    assert decision_key("trello.com/PatDoe") == decision_key(
        "https://www.trello.com/patdoe/"
    )
    assert decision_key("1 Oak St, Reno, NV") == "1 oak st reno nv"


def finished(*found, **request):
    """A scan of this person that gave these results."""
    state = intake(ScanRequest(name="Jane Doe", city="Queens", state="NY", **request))
    state = state.model_copy(update={"findings": list(found)})
    return save_node(judge_node(state))


def levels(state):
    return {f.dedup_key: f.confidence.value for f in state.findings}


def test_an_answer_can_change():
    profile = {"fullname": "Jane Doe", "email": "jane@b.com"}
    state = finished(
        Account(
            dedup_key="gh", platform="GitHub", url=PROFILE, payload={"profile": profile}
        ),
        Account(
            dedup_key="b",
            platform="B",
            url="https://b.com/x",
            payload={"profile": profile},
        ),
        PersonRecord(dedup_key="c", address=ADDRESS),
    )
    first = levels(state)
    yes = decide(state, [PROFILE], [])
    assert levels(yes)["gh"] == "confirmed" and levels(yes)["b"] == "probable"
    no = decide(yes, [], [PROFILE])
    assert "gh" not in levels(no) and levels(no)["b"] == "unverified"
    assert levels(decide(no, [PROFILE], [])) == levels(yes)
    # the scan on the disk can change too, and nothing of the old answer stays
    again = repository.load_scan_state(state.run_id)
    assert again["found"]["findings"][0]["confidence"] == first["gh"]


def test_a_person_that_the_user_removed_from_a_broker_page_comes_back():
    page = BrokerExposure(
        dedup_key="p",
        broker="Spokeo",
        records=[
            BrokerRecord(name="Jane Doe", addresses=[ADDRESS]),
            BrokerRecord(name="Jane Doe", addresses=["2 Elm St, Reno, NV"]),
        ],
    )
    state = decide(finished(page), [], [ADDRESS])
    assert len(state.findings[0].records) == 1
    state = decide(state, [ADDRESS], [])
    assert [r.addresses for r in state.findings[0].records] == [[ADDRESS]]
