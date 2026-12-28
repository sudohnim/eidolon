"""A hook of Claude Code: it looks at each step of the browser before it starts.

A step to a site of a playbook goes on. For another site the user must say yes.
"""

from __future__ import annotations

import json
import re
import sys
from collections.abc import Iterator
from typing import Any
from urllib.parse import urlsplit

from eidolon.config import is_unattended
from eidolon.core.playbooks import link_problem, playbooks

#: reads where a form sends its data
READ_FORMS = "[...document.forms].map(f => f.action)"
#: a search shows links, and /url would lead to another site
_SEARCH = ("www.google.com", "/search")
_CODE = re.compile(r"evaluate|javascript|run_code|script", re.I)
#: the only steps of a run without the user: they open and read a page
_READS = re.compile(
    r"(browser_)?(navigate(_back)?|snapshot|take_screenshot|wait_for|tabs(_\w+)?|close"
    r"|batch|read_page|get_page_text|find|WebFetch)"
)
_SCRIPTS = ("function", "text", "code", "script", "expression")
_LOOKS = ("screenshot", "scroll", "scroll_to", "wait", "zoom")
_SSN = re.compile(r"(?<![\d-])\d{3}-\d{2}-\d{4}(?![\d-])")
_CARD = re.compile(r"(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)")


def _steps(name: str, given: Any) -> Iterator[tuple[str, dict[str, Any]]]:
    """The call, and each call in it: one call can hold a list of steps."""
    if isinstance(given, list):
        for one in given:
            yield from _steps(name, one)
    elif isinstance(given, dict):
        inner = given.get("name")
        name = inner if isinstance(inner, str) and "input" in given else name
        yield name, given
        for value in given.values():
            yield from _steps(name, value)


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


def _only_reads(tool: str, step: dict[str, Any]) -> bool:
    name = tool.rpartition("__")[2]
    if name == "computer":
        return step.get("action") in _LOOKS
    if _CODE.search(name):
        code = [v for k, v in step.items() if k in _SCRIPTS]
        return all(_bare(str(x)) == READ_FORMS for x in code)
    return bool(_READS.fullmatch(name))


def _bare(code: str) -> str:
    return code.strip().removeprefix("() =>").strip(" ;")


def verdict(tool: str, given: Any) -> tuple[str, str]:
    """("deny" or "ask" or "", the reason)"""
    if not is_unattended():
        return _verdict(tool, given)
    if not all(_only_reads(name, step) for name, step in _steps(tool, given)):
        return "deny", "a run without the user only opens and reads pages"
    decision, reason = _verdict(tool, given)
    return "deny" if decision else "", reason


def _verdict(tool: str, given: Any) -> tuple[str, str]:
    typed = json.dumps(given, ensure_ascii=False)
    if _SSN.search(typed) or any(_is_card(x[0]) for x in _CARD.finditer(typed)):
        return "deny", "no site gets an ID number or a card number"
    for name, step in _steps(tool, given):
        for key, value in step.items():
            if key in ("url", "urls"):
                for url in value if isinstance(value, list) else [value]:
                    if problem := _site_problem(str(url)):
                        return "ask", problem
            elif _CODE.search(name) and isinstance(value, str) and "(" in value:
                if _bare(value) != READ_FORMS:
                    return "ask", "a script can send data to each site"
    return "", ""


def main() -> None:
    try:
        call = json.load(sys.stdin)
        decision, reason = verdict(call["tool_name"], call["tool_input"])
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
