"""What the server asks the user itself, so that no agent can answer for them."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

from eidolon.app.runner import plan_of
from eidolon.core import repository, subjects
from eidolon.core.optout import Approval
from eidolon.core.pages import SeenPage
from eidolon.core.playbooks import playbook_of
from eidolon.core.streets import hider
from eidolon.report.sanitize import sanitize_inline

#: the arguments that a client can send as a JSON text
_NESTED = ("batch", "page", "mine", "not_mine")


def parsed(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """The arguments as the tool reads them: the user must see what it does."""
    out = dict(arguments)
    for key in _NESTED if name in ("approve_batch", "add_page", "update_plan") else ():
        if isinstance(value := out.get(key), str) and value[:1] in ("[", "{"):
            out[key] = json.loads(value)
    return out


def question(name: str, arguments: dict[str, Any]) -> str:
    """The question that a call needs, or "" for a call without one."""
    if name not in _QUESTIONS or not (scan_id := arguments.get("scan_id")):
        return ""
    # a wrong scan gives its error before the user gets a question
    repository.load(str(scan_id))
    rest = {k: v for k, v in arguments.items() if k != "scan_id"}
    return _QUESTIONS[name](str(scan_id), **rest)


#: what a run without the user can call: it searches and prepares
_SEARCHES = (
    *("list_scans", "get_plan", "get_steps", "get_run", "get_playbook", "check_link"),
    *("add_page", "update_run"),
)
ALONE = (
    "This run is without the user, so it only searches and prepares. Leave this step "
    "for the user, and go on with the next search."
)


def is_alone(name: str, arguments: dict[str, Any]) -> bool:
    """If a run without the user can do this call."""
    results = ("found", "not found", "broken", "needs user")
    searched = arguments.get("status", "found") in results
    return name in _SEARCHES and searched and not question(name, arguments)


def unasked(name: str, arguments: dict[str, Any]) -> str:
    """The error for a client that cannot show the question of a call."""
    scan_id = arguments["scan_id"]
    said = [*(arguments.get("mine") or []), *(arguments.get("not_mine") or [])]
    about_pages = any(playbook_of(urlsplit(x).hostname or "") for x in said)
    error = (
        "This client cannot show the question of eidolon to the user, so eidolon "
        "stopped this call."
    )
    if name == "reveal_credentials":
        return error
    command, then = (
        ("fix", "get_plan")
        if name == "update_plan" and not about_pages
        else ("optout", "get_run")
    )
    return (
        f"{error} Ask the user to run `eidolon {command} {scan_id}` in a terminal, and "
        f"to answer there. Then call {then}. Never run it yourself."
    )


def _lines(title: str, values: list[Any]) -> str:
    return "\n".join([title, *(f"- {sanitize_inline(x)}" for x in values)])


def _batch(_: str, batch: list[Any], **__: Any) -> str:
    items = [Approval.model_validate(x) for x in batch]
    rows = [
        f"{x.page}: {', '.join(x.fields)}. Goes to: {', '.join(x.receivers)}"
        for x in items
    ]
    return _lines(f"Send these requests to leave a site? ({len(rows)})", rows)


def _decisions(scan_id: str, mine: Any = None, not_mine: Any = None, **_: Any) -> str:
    hide = hider(plan_of(scan_id))
    parts = [
        ("These are about you:", mine),
        ("These are about another person:", not_mine),
    ]
    said = [_lines(title, hide(list(values))) for title, values in parts if values]
    return "\n".join([*said, "Is this correct?"]) if said else ""


def _page(_: str, page: Any, link_from_user: bool = False, **__: Any) -> str:
    seen = SeenPage.model_validate(page)
    if seen.gone:
        return _lines("Is this page gone?", [seen.url])
    return _lines("Did you give this link?", [seen.url]) if link_from_user else ""


def _result(scan_id: str, site: str, status: str, page: str = "", **_: Any) -> str:
    """Only for an answer that closes a page of the person."""
    playbook = playbook_of(site)
    if status not in ("gone", "not found") or not playbook:
        return ""
    state = plan_of(scan_id)
    pages = subjects.requests_of(state)
    left = [p.page for p in pages if p.site == playbook.site and p.status != "gone"]
    closed = [page] if page else left
    title = f"{playbook.name} does not show these pages now. Did you see this?"
    return _lines(title, hider(state)(closed)) if closed else ""


def _passwords(_: str, **__: Any) -> str:
    return "Show your leaked passwords in this chat? The AI service then gets them too."


_QUESTIONS: dict[str, Callable[..., str]] = {
    "approve_batch": _batch,
    "update_plan": _decisions,
    "add_page": _page,
    "update_run": _result,
    "reveal_credentials": _passwords,
}
