"""A leaked record can have a list in each field."""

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
    assert {f.email for f in found} == {"jane@b.com"}
    assert len({f.dedup_key for f in found}) == 2


def test_two_phone_numbers_stay_apart(leaks):
    found = leaks({"email": "jane@b.com", "phone": ["4155550100", "4155550101"]})
    assert [f.phone for f in found.findings] == ["4155550100", "4155550101"]
    assert len({f.dedup_key for f in found.findings}) == 2


def test_a_record_of_another_mailbox_is_dropped(leaks):
    assert leaks({"email": ["jane@c.com"], "password": ["x"]}).findings == []
