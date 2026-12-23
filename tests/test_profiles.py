"""Username search: false alarms, weak and strong matches, and the clues."""

import asyncio
from types import SimpleNamespace

import pytest

from eidolon.core.registry import maigret_input
from eidolon.core.runner import build_raw_input
from eidolon.core.state import ScanState
from eidolon.pipeline.classify import intake_node
from eidolon.pipeline.collect import _apply_selector_confidence
from eidolon.report.builders import build_report_model
from eidolon.sources import maigret
from eidolon.sources.maigret import Maigret, MaigretInput, MaigretOutput, MaigretProfile

SITES = {
    "Real": "https://real.com/{}",
    "Liar": "https://liar.com/{}",
    "Game EU": "https://www.game.com/eu/{}",
    "Game US": "https://www.game.com/us/{}",
}


def test_a_site_that_finds_everybody_is_dropped(monkeypatch):
    from maigret.result import MaigretCheckStatus as Status
    from maigret.sites import MaigretDatabase

    asked = []

    async def check(username, site_dict, **_):
        asked.append((username, sorted(site_dict)))
        return {
            site: {
                "status": SimpleNamespace(
                    status=(
                        Status.CLAIMED
                        if username == "jane" or site == "Liar"
                        else Status.AVAILABLE
                    ),
                    ids_data={},
                ),
                "url_user": SITES[site].format(username),
            }
            for site in site_dict
        }

    monkeypatch.setattr("maigret.checking.maigret", check)
    monkeypatch.setattr(MaigretDatabase, "ranked_sites_dict", lambda *a, **k: SITES)
    profiles, checked, _ = asyncio.run(
        maigret._run_async(MaigretInput(username="jane"))
    )
    assert [p.platform for p in profiles] == ["Real", "Game EU"]
    assert checked == 4 and len(asked) == 2 and asked[1][0] != "jane"


def found(profile, **target):
    state = intake_node(ScanState(raw_input=build_raw_input(**target)))
    hit = MaigretProfile(platform="Site", url="https://site.com/x", profile=profile)
    [account] = Maigret().to_findings(MaigretOutput(profiles_found=[hit]))
    account.selector = maigret_input(state).username
    findings, _ = _apply_selector_confidence(state, [account])
    return state.model_copy(update={"findings": findings})


@pytest.mark.parametrize(
    "target, shown, confidence",
    [
        # the username comes from the name, so the same name proves little
        ({"name": "Jane Doe"}, "Jane Doe", "possible"),
        ({"name": "Jane Doe"}, "Janet Roe", "unverified"),
        ({"name": "Jane Doe", "username": "@jd92"}, "Jane Doe", "probable"),
        ({"username": "jd92"}, "", "possible"),
    ],
)
def test_the_strength_of_a_profile_match(target, shown, confidence):
    profile = {"fullname": shown} if shown else {}
    [account] = found(profile, **target).findings
    assert account.confidence.value == confidence


def test_the_report_shows_the_clues_of_each_profile():
    state = found({"fullname": "Jane D", "country": "Peru"}, name="Jane Doe")
    [group] = build_report_model(state).known_groups
    assert group.items[0] == "Site: name Jane D, country Peru. https://site.com/x"
    assert "--username" in group.items[-1]


def test_a_bad_username_is_refused():
    with pytest.raises(ValueError):
        build_raw_input(username="jane doe; rm")
