"""The rules of the lock in eidolon/relay.py that need no look at the open page."""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urlsplit

from eidolon.config import is_unattended
from eidolon.core import people
from eidolon.core.optout import OptOut
from eidolon.core.playbooks import link_problem, playbook_of, playbooks, version

#: a search shows links, and /url would lead to another site
_SEARCH = ("www.google.com", "/search")
#: the steps that only open and read a page
_READS = (
    *("browser_navigate", "browser_navigate_back", "browser_snapshot"),
    *("browser_take_screenshot", "browser_wait_for", "browser_tabs", "browser_close"),
)
#: the steps that can type or click. The lock refuses each tool that it does not know
STEPS = (
    *("browser_click", "browser_hover", "browser_type", "browser_fill_form"),
    *("browser_select_option", "browser_press_key", "browser_handle_dialog"),
)
LINK = re.compile(r"(?:https?://)?(?:[\w-]+\.)+[a-z]{2,}(?::\d+)?/[^\s\"'<>]+", re.I)
_SSN = re.compile(r"(?<![\d-])\d{3}-\d{2}-\d{4}(?![\d-])")
_CARD = re.compile(r"(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)")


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


def only_reads(tool: str, given: dict[str, Any]) -> bool:
    # it closes the dialog without a yes
    is_no = tool == "browser_handle_dialog" and given.get("accept") is False
    return is_no or tool in _READS


def verdict(tool: str, given: dict[str, Any]) -> tuple[str, str]:
    """("deny" or "ask" or "", the reason)"""
    typed = json.dumps(given, ensure_ascii=False)
    if _SSN.search(typed) or any(_is_card(x[0]) for x in _CARD.finditer(typed)):
        return "deny", "no site gets an ID number or a card number"
    # a yes of the user starts the step as it is, so these come before a question
    if tool not in (*_READS, *STEPS) or given.get("promptText"):
        return "deny", f"eidolon cannot check {tool}"
    if "filename" in given:
        return "deny", "a file would keep the page"
    if not only_reads(tool, given):
        problem = "a run without the user only opens and reads pages"
        return ("deny", problem) if is_unattended() else ("", "")
    if "url" in given and (problem := _site_problem(str(given["url"]))):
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
