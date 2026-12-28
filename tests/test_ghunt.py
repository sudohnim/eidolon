"""GHunt runs as a program, and its own classes write the JSON of these tests."""

import json
import subprocess
from pathlib import Path

import pytest
from ghunt.objects.encoders import GHuntEncoder
from ghunt.parsers.people import (
    Person,
    PersonInAppReachability,
    PersonName,
    PersonPhoto,
)

from eidolon.core.merge import merge_findings
from eidolon.core.state import ScanState
from eidolon.sources.base import collect
from eidolon.sources.ghunt import Ghunt
from eidolon.sources.inputs import EmailInput


def _profile(name="Jane Doe", default_photo=False, number="104"):
    person = Person()
    person.personId = number
    person.names["PROFILE"] = PersonName()
    person.names["PROFILE"].fullname = name
    person.profilePhotos["PROFILE"] = PersonPhoto()
    person.profilePhotos["PROFILE"].url = "https://lh3.googleusercontent.com/a/x"
    person.profilePhotos["PROFILE"].isDefault = default_photo
    person.inAppReachability["PROFILE"] = PersonInAppReachability()
    person.inAppReachability["PROFILE"].apps = ["Youtube", "Maps"]
    return {
        "PROFILE_CONTAINER": {
            "profile": person,
            "play_games": {"profile": {"display_name": "JaneGames"}},
            "maps": {
                "photos": [],
                "reviews": [],
                "stats": {"Reviews": 3, "Ratings": 1, "Photos": 2},
            },
            "calendar": {"details": {"id": "x"}, "events": {"items": []}},
        }
    }


@pytest.fixture
def ghunt(monkeypatch, tmp_path):
    """Run the source with this answer of the program."""

    def run(answer=None, stderr="", code=0):
        def program(args, **kwargs):
            if answer is not None:
                text = json.dumps(answer, cls=GHuntEncoder)
                Path(args[args.index("--json") + 1]).write_text(text)
            return subprocess.CompletedProcess(args, code, "", stderr)

        monkeypatch.setenv("TEST_MODE", "false")
        monkeypatch.setattr("eidolon.sources.ghunt.CREDS_PATH", tmp_path)
        monkeypatch.setattr("subprocess.run", program)
        return collect(Ghunt(), EmailInput(email="jane.doe@example.com"))

    return run


def test_the_layout_of_the_installed_ghunt_gives_the_details(ghunt):
    [found] = ghunt(_profile()).findings
    assert found.title == "Google account: Jane Doe"
    assert found.account_name == "Jane Doe"
    assert found.photo_url == "https://lh3.googleusercontent.com/a/x"
    assert found.services == ["Youtube", "Maps"]
    assert found.maps_entries == 6
    assert found.maps_url == "https://www.google.com/maps/contrib/104"
    assert found.games_name == "JaneGames"
    assert found.public_calendar


def test_a_default_picture_shows_nothing(ghunt):
    [found] = ghunt(_profile(name="", default_photo=True)).findings
    assert found.title == "Google account" and not found.photo_url


def test_two_google_accounts_are_two_results(ghunt):
    first = ghunt(_profile()).findings
    second = ghunt(_profile("J. D. Doe", number="205")).findings
    names = {f.account_name for f in merge_findings(first, second)}
    assert names == {"Jane Doe", "J. D. Doe"}
    assert len(merge_findings(first, ghunt(_profile()).findings)) == 1


def test_the_report_names_what_the_google_account_shows(ghunt):
    from eidolon.analysis.facts import _state_what_is_known

    shown = _state_what_is_known(ScanState(findings=ghunt(_profile()).findings))
    assert shown.google_footprint == [
        "Name: Jane Doe",
        "Profile picture: https://lh3.googleusercontent.com/a/x",
        "6 reviews and photos on Google Maps: https://www.google.com/maps/contrib/104",
        "Name in Play Games: JaneGames",
        "Public calendar",
        "Active services: Youtube, Maps",
    ]


def test_a_new_layout_is_an_error(ghunt):
    result = ghunt({"profile": {"name": "Jane Doe"}})
    assert result.status == "error" and "layout" in result.detail


@pytest.mark.parametrize(
    "stderr, status, detail",
    [
        ("[-] The target wasn't found.", "ok", ""),
        ("[-] Given information does not match a public Google Account.", "ok", ""),
        ("ghunt.errors.GHuntLoginError: [-] Not logged in.", "error", "ghunt login"),
        (
            "ghunt.errors.GHuntInvalidSession: Please generate a new session",
            "error",
            "ghunt login",
        ),
        ("Traceback\nhttpx.ConnectError: no route", "error", "ConnectError: no route"),
    ],
)
def test_only_a_clear_answer_reads_as_not_found(ghunt, stderr, status, detail):
    result = ghunt(stderr=stderr, code=1)
    assert result.status == status and not result.findings
    assert detail in (result.detail or "")
