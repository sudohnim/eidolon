"""Accounts of an email: each site has its own way to say yes and no."""

import json

import anyio
import httpx
import pytest
import trio

from eidolon.sources._http import async_client
from eidolon.sources.base import collect
from eidolon.sources.email_apis import EmailApis
from eidolon.sources.holehe import Holehe, _run_async
from eidolon.sources.inputs import EmailInput

YES = {
    "auth.services.adobe.com": (200, [{"type": "individual"}]),
    "www.chess.com": (226, {"reason": "Email In Use"}),
    "api.accounts.firefox.com": (200, {"exists": True}),
    "spclient.wg.spotify.com": (200, {"status": 20}),
    "public-api.wordpress.com": (403, {"error": "email_login_not_allowed"}),
}
NO = {
    "auth.services.adobe.com": (200, []),
    "www.chess.com": (200, {"reason": "Email Available"}),
    "api.accounts.firefox.com": (200, {"exists": False}),
    "spclient.wg.spotify.com": (200, {"status": 1}),
    "public-api.wordpress.com": (404, {"error": "unknown_user"}),
}


def test_holehe_starts_no_password_recovery(monkeypatch):
    asked = set()

    async def check(func, email, client):
        asked.add(func.__name__)

    monkeypatch.setattr("eidolon.sources.holehe._check_one", check)
    trio.run(_run_async, "jane@b.com")
    assert "spotify" in asked
    assert not asked & {"adobe", "mail_ru", "odnoklassniki", "samsung"}


def test_holehe_drops_a_site_that_knows_a_random_address(monkeypatch):
    def site(name: str, says_yes):
        async def check(email, client, out):
            out.append({"name": name, "exists": says_yes(email)})

        check.__name__ = name
        return check

    async def shy(email, client, out):
        jane = email.startswith("jane")
        out.append({"name": "shy", "exists": jane, "rateLimit": not jane})

    async def dead_forum(email, client, out):
        await anyio.sleep(60)

    sites = [
        site("protonmail", lambda email: True),
        site("devrant", lambda email: email.startswith("jane")),
        site("ebay", lambda email: False),
        shy,
        dead_forum,
    ]
    monkeypatch.setenv("TEST_MODE", "false")
    monkeypatch.setattr("eidolon.sources.holehe.MAX_SECONDS", 0.1)
    monkeypatch.setattr("holehe.core.get_functions", lambda *_: sites)
    result = collect(Holehe(), EmailInput(email="jane@proton.me"))
    found = {f.platform: f.confidence.value for f in result.findings}
    # a site that refuses the control check proves less
    assert found == {"devRant": "confirmed", "Shy": "probable"}
    # Proton and the forum that never answers
    assert result.detail.startswith("INCOMPLETE: 2 platforms")


@pytest.mark.parametrize("backend", ["asyncio", "trio"])
def test_the_async_client_tries_again(monkeypatch, backend):
    answers = [429, 200]

    async def answer(self, request):
        return httpx.Response(answers.pop(0), request=request)

    async def ask() -> int:
        async with async_client() as http:
            return (await http.get("https://example.com")).status_code

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", answer)
    monkeypatch.setattr("eidolon.sources._http._backoff_delay", lambda *_: 0)
    assert anyio.run(ask, backend=backend) == 200


def _scan(monkeypatch, target: dict, others: dict):
    def answer(self, request):
        asked = f"{request.url} {request.read().decode()}"
        status, body = (target if "jane" in asked else others)[request.url.host]
        return httpx.Response(status, text=json.dumps(body), request=request)

    monkeypatch.setenv("TEST_MODE", "false")
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", answer)
    return collect(EmailApis(), EmailInput(email="jane@example.com"))


def test_yes_and_no_of_each_site(monkeypatch):
    found = _scan(monkeypatch, YES, NO).findings
    assert [f.platform for f in found] == [
        "Adobe",
        "Chess",
        "Firefox",
        "Spotify",
        "WordPress",
    ]
    assert {f.confidence for f in found} == {"confirmed"}
    assert not _scan(monkeypatch, NO, NO).findings


def test_a_site_that_says_yes_to_everybody_gives_no_account(monkeypatch):
    liar = {**NO, "www.chess.com": YES["www.chess.com"]}
    result = _scan(monkeypatch, YES, liar)
    assert "Chess" not in {f.platform for f in result.findings}
    assert "no answer from Chess" in result.detail


@pytest.mark.parametrize(
    "host, answer",
    [
        ("spclient.wg.spotify.com", (200, {"status": 130})),
        ("public-api.wordpress.com", (403, {"error": "blocked"})),
        ("www.chess.com", (403, {})),
    ],
)
def test_an_unclear_answer_is_not_a_no(monkeypatch, host, answer):
    result = _scan(monkeypatch, {**NO, host: answer}, NO)
    assert not result.findings and "no answer from" in result.detail
