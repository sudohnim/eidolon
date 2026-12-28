"""Pastes: the real answer of the vendor becomes findings."""

from datetime import datetime, timedelta, timezone

import httpx
import pytest

from eidolon.sources.base import collect
from eidolon.sources.inputs import EmailInput
from eidolon.sources.paste import Paste


def _paste(source, paste_id, date, count=139):
    return {"Source": source, "Id": paste_id, "Date": date, "EmailCount": count}


@pytest.fixture
def ask(vendor, monkeypatch):
    monkeypatch.setenv("HIBP_API_KEY", "key")

    def ask(reply):
        vendor["reply"] = reply
        return collect(Paste(), EmailInput(email="jane+x@b.com"))

    return ask


def test_each_paste_is_a_finding(ask):
    now = datetime.now(timezone.utc)
    asked = []

    def reply(request):
        asked.append(request)
        return httpx.Response(
            200,
            json=[
                _paste("Pastebin", "8Q0BvKD8", f"{now - timedelta(days=5):%FT%TZ}"),
                _paste("Slexy", "s2", f"{now - timedelta(days=200):%FT%T}", None),
                _paste("AdHocUrl", "http://siph0n.in/x", None),
                _paste("OptOut", "77", "last year"),
            ],
        )

    result = ask(reply)
    assert asked[0].url.raw_path == b"/api/v3/pasteaccount/jane%2Bx%40b.com"
    assert asked[0].headers["hibp-api-key"] == "key"
    assert result.summary == "4 pastes -- 1 posted within 90 days"
    assert [(f.title, f.url, f.email_count) for f in result.findings] == [
        ("Paste on Pastebin", "https://pastebin.com/8Q0BvKD8", 139),
        ("Paste on Slexy", "https://slexy.org/view/s2", 0),
        ("Paste on AdHocUrl", "http://siph0n.in/x", 139),
        ("Paste on OptOut", "", 139),
    ]
    assert result.findings[3].dedup_key == "paste:OptOut/77"
    assert result.findings[0].date == f"{now - timedelta(days=5):%F}"


@pytest.mark.parametrize("code, status", [(404, "ok"), (500, "error")])
def test_no_paste_is_not_an_error(ask, code, status):
    result = ask(httpx.Response(code))
    assert (result.status, result.findings) == (status, [])
