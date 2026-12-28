"""GitHub: from an email to the account, its real name and its other emails."""

import httpx
import pytest

from eidolon.core.request import ScanRequest
from eidolon.pipeline.collect import _apply_selector_confidence
from eidolon.pipeline.correlate import new_pivots
from eidolon.pipeline.intake import intake
from eidolon.pipeline.leaks import leaks_of
from eidolon.report.builders import build_report_model
from eidolon.sources import github
from eidolon.sources.base import collect
from eidolon.sources.registry import github_input


def commit(email, login="janecodes"):
    author = {"login": login} if login else None
    return {"author": author, "commit": {"author": {"email": email}}}


COMMITS = [
    commit("jane@b.com"),
    commit("Jane@Work.com"),
    commit("1+janecodes@users.noreply.github.com"),
    commit("mallory@evil.com", login=None),
]
USER = {
    "login": "janecodes",
    "html_url": "https://github.com/janecodes",
    "name": "Jane Doe",
    "type": "User",
    "blog": "",
}


@pytest.fixture
def scan(monkeypatch):
    monkeypatch.setenv("TEST_MODE", "false")

    def run(target, commits=(200, COMMITS), user=(200, USER)):
        def answer(request):
            if request.url.path == "/search/commits":
                query = request.url.params["q"]
                status, items = commits(query) if callable(commits) else commits
                body = {"items": items, "total_count": len(items)}
                return httpx.Response(status, json=body)
            assert request.url.path == "/users/janecodes"
            return httpx.Response(user[0], json=user[1])

        transport = httpx.MockTransport(answer)
        monkeypatch.setattr(github, "client", lambda: httpx.Client(transport=transport))
        state = intake(ScanRequest(**target))
        result = collect(github.Github(), github_input(state))
        found, _ = _apply_selector_confidence(state, result.findings)
        return result, state.model_copy(update={"findings": found})

    return run


def test_an_email_gives_the_account_the_name_and_a_new_email(scan):
    _, state = scan({"email": "jane@b.com"})
    assert [f.title for f in state.findings] == [
        "GitHub",
        "jane@b.com",
        "jane@work.com",
        "Jane Doe",
    ]
    assert {f.confidence.value for f in state.findings} == {"confirmed"}
    pivots = [(p.type, p.value) for p in new_pivots(state, set())]
    assert pivots == [("email", "jane@work.com"), ("username", "janecodes")]
    group = build_report_model(state).known_groups[0]
    assert group.items == [
        "jane@work.com (GitHub commits, confirmed)",
        "Jane Doe (GitHub commits, confirmed)",
    ]
    assert any("jane@work.com" in x.leak for x in leaks_of(state))


def test_a_username_counts_when_the_email_has_no_commits(scan):
    def commits(query):
        return (200, [] if "author-email" in query else COMMITS)

    result, state = scan({"email": "x@b.com", "username": "janecodes"}, commits)
    assert result.findings[0].title == "GitHub"
    assert {(f.confidence, f.selector) for f in state.findings} == {
        ("possible", "janecodes")
    }


def test_an_account_found_by_username_can_be_a_namesake(scan):
    _, state = scan({"username": "janecodes"})
    assert {f.confidence.value for f in state.findings} == {"possible"}


@pytest.mark.parametrize(
    "target, answers, status, found",
    [
        ({"email": "x@b.com"}, {"commits": (200, [])}, "ok", 0),
        ({"username": "janecodes"}, {"user": (404, {})}, "ok", 0),
        ({"username": "janecodes"}, {"user": (200, {"type": "Organization"})}, "ok", 0),
        ({"username": "janecodes"}, {"commits": (422, [])}, "ok", 2),
        ({"email": "x@b.com"}, {"commits": (403, [])}, "error", 0),
    ],
)
def test_no_account_differs_from_a_failed_check(scan, target, answers, status, found):
    result, _ = scan(target, **answers)
    assert (result.status, len(result.findings)) == (status, found)


def test_a_token_is_optional_and_a_wrong_one_is_named(vendor, monkeypatch):
    sent = []

    def answer(request):
        sent.append(request.headers.get("Authorization"))
        return httpx.Response(401 if sent[-1] else 404, json={"items": []})

    vendor["reply"] = answer
    jane = github.GithubInput(username="jane")
    assert collect(github.Github(), jane).status == "ok"
    monkeypatch.setenv("GITHUB_TOKEN", "t0ken")
    result = collect(github.Github(), jane)
    assert sent == [None, "Bearer t0ken"]
    assert result.locked_keys == {"GITHUB_TOKEN": "rejected"}
