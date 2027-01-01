"""run_scan, and the files that it writes."""

from pathlib import Path
from unittest.mock import ANY

import pytest
from pydantic import ValidationError

from eidolon.core import people, repository
from eidolon.core.request import ScanRequest, problems
from eidolon.pipeline.intake import intake
from eidolon.report import render
from tests.invented import remember, run_scan


def test_the_request_cleans_each_value():
    request = ScanRequest(
        email="A@B.com", phone="2143354529", name="John  Smith", state=" CA "
    )
    assert [c.value for c in request.identifiers()] == [
        "a@b.com",
        "+12143354529",
        "John Smith",
    ]
    assert request.state == "CA"


@pytest.mark.parametrize(
    "fields, error",
    [
        ({"email": "not-an-email"}, "email: invalid email address: 'not-an-email'"),
        ({"state": "CA"}, "give an email, a phone, a name or a username"),
        ({"name": "Jane Doe"}, "a name alone also needs a city"),
        ({"mail": "a@b.com", "username": "jd"}, "mail: Extra inputs"),
    ],
)
def test_a_wrong_request_says_what_is_wrong(fields, error):
    with pytest.raises(ValidationError) as caught:
        ScanRequest.model_validate(fields)
    assert problems(caught.value).startswith(error)


def test_an_empty_value_is_no_value():
    empty = {"phone": "", "name": None, "orgs": [], "birth_date": 0, "hide": None}
    assert ScanRequest(email="a@b.com", **empty) == ScanRequest(email="a@b.com")


def test_the_same_scan_again_has_the_same_request(tmp_path, monkeypatch):
    monkeypatch.setenv("RESULTS_OUTPUT_PATH", str(tmp_path))
    request = ScanRequest(
        username="janed",
        name="Jane Doe",
        state="NY",
        orgs=["jane.com"],
        mine=["https://x.com/janed"],
        employers=["Acme Rockets"],
        birth_date=1990,
        hide=["address"],
        start_from=["janed"],
    )
    first = intake(remember(request))
    again = intake(people.load(first.person))
    assert again == first.model_copy(update={"scanned_at": ANY})


# ── run_scan + repository round-trip ──────────────────────────────────────────


def test_run_scan_returns_result_and_writes_one_file():
    res = run_scan(ScanRequest(email="test@example.com"))
    assert res.identifier == "test@example.com"
    assert repository.scans(res.person) == [Path(res.path)]
    assert "# Your Privacy Report" in render(repository.load(res.person))


def test_repository_missing_scan_raises():
    with pytest.raises(FileNotFoundError):
        repository.load("deadbeef")
