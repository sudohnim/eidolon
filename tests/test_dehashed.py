"""A leaked record can have a list in each field."""

import hashlib

import httpx
import pytest

from eidolon.sources.base import collect
from eidolon.sources.dehashed import Dehashed
from eidolon.sources.inputs import EmailInput


@pytest.fixture
def leaks(vendor, monkeypatch):
    monkeypatch.setenv("DEHASHED_API_KEY", "x")

    def ask(*records, **body):
        entries = [{"database_name": "Site", **r} for r in records]
        vendor["reply"] = httpx.Response(200, json={"entries": entries, **body})
        return collect(Dehashed(), EmailInput(email="jane@b.com"))

    return ask


def test_each_password_is_a_finding(leaks):
    record = {
        "email": ["jane@work.com", "jane@b.com"],
        "username": ["jdoe"],
        "password": ["one", "two"],
    }
    found = leaks(record).findings
    assert [f.password.get_secret_value() for f in found] == ["one", "two"]
    assert [f.hint for f in found] == ["3 characters"] * 2
    assert {f.email for f in found} == {"jane@b.com"}
    assert len({f.dedup_key for f in found}) == 2


def test_two_phone_numbers_stay_apart(leaks):
    found = leaks({"email": "jane@b.com", "phone": ["4155550100", "4155550101"]})
    assert [f.phone for f in found.findings] == ["4155550100", "4155550101"]
    assert len({f.dedup_key for f in found.findings}) == 2


def test_a_record_of_another_mailbox_is_dropped(leaks):
    assert leaks({"email": ["jane@c.com"], "password": ["x"]}).findings == []


def test_the_key_of_a_finding_does_not_help_to_guess_the_password(leaks, output_folder):
    record = {"email": "jane@b.com", "password": "hunter2"}
    [first] = leaks(record).findings
    [again] = leaks(record).findings
    assert first.dedup_key == again.dedup_key
    for name in ("md5", "sha1", "sha256"):
        assert hashlib.new(name, b"hunter2").hexdigest()[:4] not in first.dedup_key
    key = output_folder / "local.key"
    assert key.stat().st_mode & 0o077 == 0
    key.unlink()
    assert leaks(record).findings[0].dedup_key != first.dedup_key
