"""GitHub: from an email to the account, its real name and its other emails."""

import httpx
import pytest

from eidolon.analysis.remediation import _build_deterministic_remediation
from eidolon.core.registry import github_input
from eidolon.core.state import ScanState
from eidolon.pipeline.classify import intake_node
from eidolon.pipeline.collect import _apply_selector_confidence
from eidolon.pipeline.correlate import _extract_deterministic_pivots
from eidolon.report.builders import build_report_model
from eidolon.sources import github
from eidolon.sources.base import collect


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

    def run(raw, commits=(200, COMMITS), user=(200, USER)):
        def answer(request):
            if request.url.path == "/search/commits":
                status, items = commits
                body = {"items": items, "total_count": len(items)}
                return httpx.Response(status, json=body)
            assert request.url.path == "/users/janecodes"
            return httpx.Response(user[0], json=user[1])

        transport = httpx.MockTransport(answer)
        monkeypatch.setattr(github, "client", lambda: httpx.Client(transport=transport))
        state = intake_node(ScanState(raw_input=raw))
        result = collect(github.Github(), github_input(state))
        found, _ = _apply_selector_confidence(state, result.findings)
        return result, state.model_copy(update={"findings": found})

    return run


def test_an_email_gives_the_account_the_name_and_a_new_email(scan):
    _, state = scan("email:jane@b.com")
    assert [f.title for f in state.findings] == [
        "GitHub",
        "jane@b.com",
        "jane@work.com",
        "Jane Doe",
    ]
    assert {f.confidence.value for f in state.findings} == {"confirmed"}
    pivots = [(p["type"], p["value"]) for p in _extract_deterministic_pivots(state)]
    assert pivots == [("email", "jane@work.com"), ("username", "janecodes")]
    group = build_report_model(state).known_groups[0]
    assert group.items == [
        "jane@work.com (GitHub commits, confirmed)",
        "Jane Doe (GitHub commits, confirmed)",
    ]
    advice = _build_deterministic_remediation(state)["account_hygiene"]
    assert "jane@work.com" in advice[0]


def test_an_account_found_by_username_can_be_a_namesake(scan):
    _, state = scan("username:janecodes")
    assert {f.confidence.value for f in state.findings} == {"possible"}


@pytest.mark.parametrize(
    "raw, answers, status, found",
    [
        ("email:x@b.com", {"commits": (200, [])}, "ok", 0),
        ("username:janecodes", {"user": (404, {})}, "ok", 0),
        ("username:janecodes", {"user": (200, {"type": "Organization"})}, "ok", 0),
        ("username:janecodes", {"commits": (422, [])}, "ok", 2),
        ("email:x@b.com", {"commits": (403, [])}, "error", 0),
    ],
)
def test_no_account_differs_from_a_failed_check(scan, raw, answers, status, found):
    result, _ = scan(raw, **answers)
    assert (result.status, len(result.findings)) == (status, found)
