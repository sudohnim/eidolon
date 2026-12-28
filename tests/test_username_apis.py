"""Profiles from public APIs: each site has its own way to say "no account"."""

import json

import httpx
import pytest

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


def test_profiles_and_missing_accounts(vendor):
    def answer(request):
        host = request.url.host
        if host == "hub.docker.com":
            return httpx.Response(503)
        if host not in ANSWERS:
            return httpx.Response(404)
        return httpx.Response(200, text=json.dumps(ANSWERS[host]))

    vendor["reply"] = answer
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


#: one full answer of each site, and the profile that it gives
FULL = {
    "Lichess": (
        {"profile": {"realName": "Jane", "flag": "US", "links": "https://j.com"}},
        {"fullname": "Jane", "country": "US", "website": "https://j.com"},
    ),
    "WordPress": ({"description": "My garden"}, {"bio": "My garden"}),
    "Docker Hub": (
        {"full_name": "Jane", "date_joined": "2020-01-02T00:00:00Z"},
        {"fullname": "Jane", "created_at": "2020-01-02T00:00:00Z"},
    ),
    "GitLab": (
        [{"name": "Jane", "public_email": "j@b.com"}],
        {"fullname": "Jane", "email": "j@b.com"},
    ),
    "Bluesky": (
        {"displayName": "Jane", "description": "Hi"},
        {"fullname": "Jane", "bio": "Hi"},
    ),
    "HuggingFace": ({"fullname": "Jane", "details": ""}, {"fullname": "Jane"}),
    "Scratch": (
        {"profile": {"country": "France"}, "history": {"joined": "2020-01-02"}},
        {"country": "France", "created_at": "2020-01-02"},
    ),
    "Keybase": (
        {"them": [{"profile": {"full_name": "Jane", "location": "Reno"}}]},
        {"fullname": "Jane", "location": "Reno"},
    ),
    "dev.to": (
        {"name": "Jane", "github_username": "janed"},
        {"fullname": "Jane", "github": "janed"},
    ),
    "codeberg.org": (
        {"full_name": "Jane", "website": "https://j.com"},
        {"fullname": "Jane", "website": "https://j.com"},
    ),
    "MixCloud": (
        {"name": "Jane", "city": "Reno"},
        {"fullname": "Jane", "location": "Reno"},
    ),
}


@pytest.mark.parametrize("platform", FULL)
def test_each_site_gives_its_profile(platform):
    [site] = [s for s in ua.SITES if s.platform == platform]
    body, profile = FULL[platform]
    assert site.read(body) == profile


def test_no_answer_is_not_an_empty_answer(vendor):
    vendor["reply"] = httpx.Response(503)
    result = collect(ua.UsernameApis(), UsernameInput(username="janed"))
    assert (result.status, result.findings) == ("error", [])


def test_a_merge_keeps_the_details_of_both_sources():
    plain = Account(dedup_key="account:x", platform="X")
    full = Account(
        dedup_key="account:x", platform="X", payload={"profile": {"country": "AU"}}
    )
    plain.provenance.source, full.provenance.source = "maigret", "username_apis"
    for pair in ([plain, full], [full, plain]):
        (merged,) = merge_findings(pair[:1], pair[1:])
        assert merged.payload["profile"] == {"country": "AU"}
