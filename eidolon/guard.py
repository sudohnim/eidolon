"""A hook of Claude Code: it looks at each step of the browser before it starts.

A step that opens or reads a site of a playbook goes on. The user must say yes to
another site, and to a click or a typed text that their OK for a batch does not cover.
"""

from __future__ import annotations

import json
import re
import sys
from collections.abc import Iterator
from typing import Any
from urllib.parse import urlsplit

from eidolon.config import is_unattended
from eidolon.core import people
from eidolon.core.optout import OptOut
from eidolon.core.playbooks import link_problem, playbook_of, playbooks, version
from eidolon.core.request import decision_key

#: the only script that can run: it reads where a form sends its data
READ_FORMS = "[...document.forms].map(f => f.getAttribute('action'))"
#: a search shows links, and /url would lead to another site
_SEARCH = ("www.google.com", "/search")
_CODE = re.compile(r"evaluate|javascript|run_code|script", re.I)
#: the only steps of a run without the user: they open and read a page
_READS = re.compile(
    r"(browser_)?(navigate(_back)?|snapshot|take_screenshot|wait_for|tabs(_\w+)?|close"
    r"|read_page|get_page_text|find|WebFetch)"
)
#: eidolon-browser checks its own steps, and it sees the page
LOCKED = "mcp__plugin_eidolon_browser__"
#: what a tool for scripts gets next to the script
_NO_SCRIPT = ("action", "tabId", "element", "ref", "target")
_LOOKS = ("screenshot", "scroll", "scroll_to", "wait", "zoom")
LINK = re.compile(r"(?:https?://)?(?:[\w-]+\.)+[a-z]{2,}(?::\d+)?/[^\s\"'<>]+", re.I)
_SSN = re.compile(r"(?<![\d-])\d{3}-\d{2}-\d{4}(?![\d-])")
_CARD = re.compile(r"(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)")


def steps(name: str, given: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
    """The call, or each call in its list. A list in another form raises."""
    if name.endswith("batch"):
        for call in given["actions"]:
            yield from steps(call["name"], dict(call["input"]))
    else:
        yield name.rpartition("__")[2], given


def _is_card(text: str) -> bool:
    """The last digit of a card number proves the others."""
    digits = [int(x) for x in re.sub(r"\D", "", text)][::-1]
    doubled = [sum(divmod(2 * x, 10)) for x in digits[1::2]]
    return (sum(digits[::2]) + sum(doubled)) % 10 == 0


def _site_problem(url: str) -> str:
    if url in ("back", "forward", "about:blank"):
        return ""
    url = url if re.match(r"[a-z][a-z0-9+.-]*:", url, re.I) else f"https://{url}"
    parts = urlsplit(url)
    if (parts.scheme, parts.netloc, parts.path) == ("https", *_SEARCH):
        return ""
    if any(not link_problem(site, url) for site in playbooks()):
        return ""
    return f"{parts.hostname or parts.scheme} is not a site of a playbook"


def only_reads(name: str, step: dict[str, Any]) -> bool:
    if name == "computer":
        return step.get("action") in _LOOKS
    if name == "browser_handle_dialog":
        # it closes the dialog without a yes
        return step.get("accept") is False
    if name == "preview_start":
        # with a name it starts a program
        return set(step) == {"url"}
    return _reads_forms(step) if _CODE.search(name) else bool(_READS.fullmatch(name))


def _reads_forms(step: dict[str, Any]) -> bool:
    code = [str(v).strip() for k, v in step.items() if k not in _NO_SCRIPT]
    return [x.removeprefix("() =>").strip(" ;") for x in code] == [READ_FORMS]


def verdict(tool: str, given: Any) -> tuple[str, str]:
    """("deny" or "ask" or "", the reason)"""
    typed = json.dumps(given, ensure_ascii=False)
    if _SSN.search(typed) or any(_is_card(x[0]) for x in _CARD.finditer(typed)):
        return "deny", "no site gets an ID number or a card number"
    parts = list(steps(tool, given))
    if any(_CODE.search(name) and not _reads_forms(step) for name, step in parts):
        return "deny", f"a script can send data to each site. Only {READ_FORMS} can run"
    if is_unattended() and not all(only_reads(name, step) for name, step in parts):
        return "deny", "a run without the user only opens and reads pages"
    for _, step in parts:
        links = [step[key] for key in ("url", "urls") if key in step]
        for url in [x for y in links for x in (y if isinstance(y, list) else [y])]:
            if problem := _site_problem(str(url)):
                return "deny" if is_unattended() else "ask", problem
    return "", ""


def approved() -> list[tuple[people.Person, OptOut]]:
    """Each page with an OK of the user that still counts."""
    return [
        (person, p)
        for person in people.everyone()
        for p in person.optouts
        if p.page
        and p.status in ("approved", "sent")
        and playbook_of(p.site)
        and p.playbook == version(p.site)
    ]


def _without_ok(step: dict[str, Any], is_call: bool) -> str:
    """Why no OK of the user covers a step, or "". The hook does not see the page."""
    pages = {decision_key(page.page) for _, page in approved()}
    if not pages:
        return "the user gave no OK for a request to this page"
    # the url of the call is the form, and each other link is data
    typed = [str(v) for k, v in step.items() if k != "url" or not is_call]
    for link in LINK.findall(" ".join(typed)):
        if decision_key(link) not in pages:
            return f"the user gave no OK for {link}"
    return ""


def _check(tool: str, given: Any) -> tuple[str, str]:
    if tool.startswith(LOCKED):
        return "", ""
    decision, reason = verdict(tool, given)
    if decision:
        return decision, reason
    for name, step in steps(tool, given):
        if not only_reads(name, step) and (reason := _without_ok(step, step is given)):
            return "ask", reason
    return "", ""


def main() -> None:
    try:
        call = json.load(sys.stdin)
        decision, reason = _check(call["tool_name"], call["tool_input"])
    except Exception as exc:
        # with the code 2, Claude Code stops the step
        print(f"eidolon could not check this step: {exc!r}", file=sys.stderr)
        sys.exit(2)
    if decision:
        answer = {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": f"eidolon: {reason}",
        }
        print(json.dumps({"hookSpecificOutput": answer}))
