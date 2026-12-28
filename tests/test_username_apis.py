"""Profiles from public APIs: each site has its own way to say "no account"."""

import json

import httpx

from eidolon.core.findings import Account
from eidolon.core.merge import merge_findings
from eidolon.sources import username_apis as ua
from eidolon.sources.base import collect
from eidolon.sources.inputs import UsernameInput

ANSWERS = {
    "api.chess.com": {
        "name": "Jane Doe",
        "country": "https://api.chess.com/pub/country/AU",
    },
    "lichess.org": {"disabled": True},
    "gitlab.com": [],
    "keybase.io": {"them": [None]},
    "codeforces.com": {"result": [{"firstName": "Jane", "city": "Reno"}]},
}


def test_profiles_and_missing_accounts(monkeypatch):
    def answer(self, request):
        host = request.url.host
        if host == "hub.docker.com":
            return httpx.Response(503, request=request)
        if host not in ANSWERS:
            return httpx.Response(404, request=request)
        return httpx.Response(200, text=json.dumps(ANSWERS[host]), request=request)

    monkeypatch.setenv("TEST_MODE", "false")
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", answer)
    result = collect(ua.UsernameApis(), UsernameInput(username="janed"))
    found = {f.platform: f for f in result.findings}
    assert set(found) == {"Chess", "codeforces.com"}
    assert found["Chess"].payload["profile"] == {
        "fullname": "Jane Doe",
        "country": "AU",
    }
    assert found["Chess"].url == "https://www.chess.com/member/janed"
    assert found["codeforces.com"].payload["profile"]["location"] == "Reno"
    assert "Docker Hub" in result.detail


def test_a_merge_keeps_the_details_of_both_sources():
    plain = Account(dedup_key="account:x", platform="X")
    full = Account(
        dedup_key="account:x", platform="X", payload={"profile": {"country": "AU"}}
    )
    plain.provenance.source, full.provenance.source = "maigret", "username_apis"
    for pair in ([plain, full], [full, plain]):
        (merged,) = merge_findings(pair[:1], pair[1:])
        assert merged.payload["profile"] == {"country": "AU"}
