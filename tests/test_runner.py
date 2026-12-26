"""run_scan, and the files that it writes."""

import os
import shutil
from pathlib import Path
from unittest.mock import ANY

import pytest
from pydantic import ValidationError

os.environ["TEST_MODE"] = "true"
os.environ.setdefault("HIBP_API_KEY", "test")
os.environ.setdefault("APIFY_API_TOKEN", "test")
os.environ.setdefault("APIFY_ACTOR_ID", "test")
os.environ["RESULTS_OUTPUT_PATH"] = "/tmp/eidolon_runner_test/"

from eidolon.core import repository, runner  # noqa: E402
from eidolon.core.request import ScanRequest, problems  # noqa: E402
from eidolon.pipeline.intake import intake  # noqa: E402
from eidolon.report import render  # noqa: E402


@pytest.fixture(autouse=True)
def cleanup_output():
    yield
    out = Path("/tmp/eidolon_runner_test")
    if out.exists():
        shutil.rmtree(out)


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
    empty = {"phone": "", "name": None, "orgs": [], "birth_year": 0, "hide": None}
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
        birth_year=1990,
        hide=["address"],
        start_from=["janed"],
    )
    first = intake(request)
    assert intake(ScanRequest.of(first), first.run_id) == first.model_copy(
        update={"scanned_at": ANY}
    )


# ── run_scan + repository round-trip ──────────────────────────────────────────


def test_run_scan_returns_result_and_writes_one_file():
    res = runner.run_scan(ScanRequest(email="test@example.com"))
    assert res.scan_id  # run_id minted by intake
    assert res.identifier == "test@example.com"
    assert Path(res.path).exists()
    assert len(list(Path(res.path).parent.glob(f"*{res.scan_id}*"))) == 1


def test_repository_load_and_list():
    res = runner.run_scan(ScanRequest(email="test@example.com"))
    assert "# Your Privacy Report" in render(repository.load(res.scan_id))

    scans = repository.list_scans()
    assert any(s.scan_id == res.scan_id for s in scans)


def test_repository_missing_scan_raises():
    with pytest.raises(FileNotFoundError):
        repository.load("deadbeef")
