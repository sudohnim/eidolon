"""The user marks a result as theirs or not, and later scans remember it."""

import json

import pytest

from eidolon.analysis.narrative import _postprocess_analysis
from eidolon.core.findings import Account, Confidence, PersonRecord
from eidolon.core.runner import build_raw_input
from eidolon.core.state import ScanState, Selector
from eidolon.pipeline.classify import intake_node
from eidolon.pipeline.correlate import _extract_deterministic_pivots
from eidolon.pipeline.decisions import decision_node
from eidolon.report.builders import build_report_model

PROFILE = "https://www.github.com/jane.doe"
ADDRESS = "1 Oak St, Astoria, NY 11102"


@pytest.fixture(autouse=True)
def output(tmp_path, monkeypatch):
    monkeypatch.setenv("RESULTS_OUTPUT_PATH", str(tmp_path))
    return tmp_path


def scan(city="Queens", **decisions):
    raw = build_raw_input(name="Jane Doe", city=city, state="NY", **decisions)
    state = intake_node(ScanState(raw_input=raw))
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
    assert len(scan(not_mine=["https://x.com/jane.doe"]).findings) == 3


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
    [risk] = _postprocess_analysis(state, {})["top_risks"]
    assert "if this record is yours" not in risk


def test_a_profile_that_the_scan_did_not_find_is_added():
    state = scan(mine=["https://www.linkedin.com/in/janed92"])
    added = state.findings[-1]
    assert (added.platform, added.confidence.value) == ("linkedin.com", "confirmed")
    [pivot] = _extract_deterministic_pivots(state)
    assert (pivot["type"], pivot["value"]) == ("username", "janed92")


def test_later_scans_of_the_same_person_remember(output):
    first = scan(mine=[PROFILE], not_mine=[ADDRESS])
    (output / f"x_{first.run_id}.json").write_text(
        json.dumps(first.model_dump(mode="json"))
    )
    again = scan()
    assert (again.mine, again.not_mine) == ([PROFILE], [ADDRESS])
    # the newest word of the user counts
    changed = scan(not_mine=[PROFILE])
    assert (changed.mine, changed.not_mine) == ([], [PROFILE, ADDRESS])
    # a namesake in another city is another person
    assert scan(city="Buffalo").mine == []


@pytest.mark.parametrize("bad", ["", "x\nemail:a@b.com", "y" * 301])
def test_a_decision_cannot_add_other_input(bad):
    with pytest.raises(ValueError):
        build_raw_input(name="Jane Doe", mine=[bad])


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
    pivots = {(p["type"], p["value"]) for p in _extract_deterministic_pivots(out)}
    assert pivots == {("email", "jane@b.com"), ("username", "janed92")}


def test_a_link_copied_from_the_pdf_is_the_same_link():
    from eidolon.pipeline.decisions import _key

    assert _key("trello.com/PatDoe") == _key("https://www.trello.com/patdoe/")
    assert _key("1 Oak St, Reno, NV") == "1 oak st reno nv"
