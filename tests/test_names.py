"""The username that a person can have."""

import pytest

from eidolon.core.names import guess_username
from eidolon.core.request import ScanRequest
from eidolon.pipeline.intake import intake
from eidolon.sources.registry import likely_username_input


@pytest.mark.parametrize(
    "kind, value, username",
    [
        ("email", "jane.doe@b.com", "jane.doe"),
        ("email", "jane+shop@b.com", "jane"),
        ("email", "Info@b.com", ""),
        ("email", "no-reply@b.com", ""),
        ("name", "Zoë O'Neil", "zoeoneil"),
        ("phone", "+14155550100", ""),
    ],
)
def test_the_guess(kind, value, username):
    assert guess_username(kind, value) == username


def test_the_mailbox_of_a_team_starts_no_username_search():
    assert likely_username_input(intake(ScanRequest(email="info@b.com"))) is None
