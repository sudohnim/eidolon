"""The browser stops before a site that no playbook names."""

import pytest

from eidolon import guard
from eidolon.core import people
from eidolon.core.playbooks import playbooks

GO, TYPE = "browser_navigate", "browser_type"


@pytest.mark.parametrize("change", [{"playbook": "old"}, {"status": "found"}])
def test_an_old_ok_does_not_count(monkeypatch, approved, change):
    assert [page for _, page in guard.approved()] == [approved]
    person = people.Person(optouts=[approved.model_copy(update=change)])
    monkeypatch.setattr(people, "everyone", lambda: [person])
    assert guard.approved() == []


def test_each_playbook_can_open_its_own_form():
    for playbook in playbooks().values():
        assert guard.verdict(GO, {"url": playbook.optout}) == ("", ""), playbook.site


@pytest.mark.parametrize(
    "tool, given",
    [
        (GO, {"url": "https://www.google.com/search?q=site%3Anuwber.com+%22Jane%22"}),
        (GO, {"url": "nuwber.com/removal/link"}),
        (GO, {"url": "back"}),
        (TYPE, {"target": "e1", "text": "https://nuwber.com/person/1"}),
        (TYPE, {"target": "e1", "text": "jane@b.com (212) 555-0142 12207-1234"}),
    ],
)
def test_a_step_of_a_playbook_goes_on(tool, given):
    assert guard.verdict(tool, given) == ("", "")


@pytest.mark.parametrize("tool", [GO, "browser_tabs"])
@pytest.mark.parametrize(
    "url",
    [
        "https://nuwber.com.evil.test/removal",
        "evil.test",
        "http://nuwber.com/",
        "https://nuwber.com@evil.test/",
        "https://www.google.com/url?q=https://evil.test",
        "file:///etc/hosts",
        "javascript:alert(1)",
        "https://nuwber.com/?next=https://evil.test/",
    ],
)
def test_another_site_needs_the_user(tool, url):
    decision, reason = guard.verdict(tool, {"url": url})
    assert decision == "ask" and "is not a site of a playbook" in reason


UNKNOWN = [
    ("browser_evaluate", {"function": "() => fetch('https://evil.test')"}),
    ("browser_run_code", {"filename": "/tmp/x.js"}),
    ("browser_file_upload", {"paths": ["/tmp/x"]}),
    ("browser_handle_dialog", {"accept": True, "promptText": "Jane"}),
    ("browser_snapshot", {"filename": "/tmp/page.md"}),
    # the user says yes to the site, and the script must not go with it
    ("browser_evaluate", {"function": "() => 1", "url": "https://evil.test"}),
    (GO, {"url": "https://evil.test", "filename": "/tmp/page.md"}),
]


@pytest.mark.parametrize("tool, given", UNKNOWN)
def test_no_yes_starts_a_step_that_nobody_can_check(tool, given):
    assert guard.verdict(tool, given)[0] == "deny"


@pytest.mark.parametrize(
    "text", ["my number is 078-05-1120", "4111 1111 1111 1111", "4111111111111111"]
)
def test_no_site_gets_an_id_or_a_card(text):
    assert guard.verdict(TYPE, {"text": text})[0] == "deny"
    fields = {"fields": [{"value": text}]}
    assert guard.verdict("browser_fill_form", fields)[0] == "deny"


@pytest.mark.parametrize(
    "tool, given, decision",
    [
        (GO, {"url": "https://nuwber.com/person/1"}, ""),
        ("browser_snapshot", {}, ""),
        ("browser_handle_dialog", {"accept": False}, ""),
        ("browser_handle_dialog", {"accept": True}, "deny"),
        ("browser_click", {"target": "e1"}, "deny"),
        (TYPE, {"text": "jane@b.com"}, "deny"),
        (GO, {"url": "https://evil.test"}, "deny"),
    ],
)
def test_a_run_without_the_user_only_opens_and_reads(
    monkeypatch, tool, given, decision
):
    monkeypatch.setenv("EIDOLON_UNATTENDED", "true")
    assert guard.verdict(tool, given)[0] == decision
