"""A program between an AI client and its browser server: it checks each step.

A client without the hook of Claude Code starts it: eidolon-browser COMMAND...
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import threading
from collections.abc import Callable
from typing import IO, Any
from urllib.parse import urlsplit

from eidolon import guard
from eidolon.core import subjects
from eidolon.core.logging import configure_logging
from eidolon.core.optout import OptOut
from eidolon.core.playbooks import playbook_of, version
from eidolon.core.request import decision_key
from eidolon.report.sanitize import sanitize_inline

Message = dict[str, Any]
Send = Callable[[Message], None]
_LINK = re.compile(r"(?:https?://)?(?:[\w-]+\.)+[a-z]{2,}(?::\d+)?/[^\s\"'<>]+", re.I)
#: after one of these the open page is not known
_MOVES = re.compile(r"(browser_)?(navigate_back|tabs(_\w+)?)")
REFUSED = (
    "eidolon stopped this step: {}. Do not try it in another way. A site gets data "
    "only after the OK of the user for the batch: see get_run."
)


def _approved() -> list[OptOut]:
    """The pages with an OK of the user for the playbook of today."""
    return [
        p
        for person in subjects.everyone()
        for p in person.optouts
        if p.page
        and p.status in ("approved", "sent")
        and playbook_of(p.site)
        and p.playbook == version(p.site)
    ]


def _site_after(site: str, tool: str, step: Message, is_call: bool) -> str:
    """The site that is open after a step, or "" if nobody can know it."""
    url = step.get("url")
    if isinstance(url, str) and (is_call or guard.only_reads(tool, step)):
        host = urlsplit(url if "://" in url else f"https://{url}").hostname or ""
        playbook = playbook_of(host)
        return playbook.site if playbook else ""
    return "" if _MOVES.fullmatch(tool.rpartition("__")[2]) else site


def _tab(step: Message) -> str:
    """The tab that a step names, or "" for the open one."""
    inner = step.get("input")
    return str(step.get("tabId") or (_tab(inner) if isinstance(inner, dict) else ""))


class Relay:
    def __init__(self, to_client: Send, to_browser: Send) -> None:
        self.to_client, self.to_browser = to_client, to_browser
        self.can_ask = False
        #: tab -> the site of the last link that it opened
        self.sites: dict[str, str] = {}
        #: the id of a question -> the step that waits for its answer
        self.waiting: dict[str, Message] = {}
        self.count = 0

    def from_client(self, message: Message) -> None:
        method, given = message.get("method"), message.get("params") or {}
        if method == "initialize":
            way = (given.get("capabilities") or {}).get("elicitation")
            self.can_ask = way is not None and (not way or "form" in way)
        elif method == "notifications/cancelled":
            late = given.get("requestId")
            self.waiting = {k: v for k, v in self.waiting.items() if v["id"] != late}
        elif method is None and message.get("id") in self.waiting:
            step = self.waiting.pop(message["id"])
            if (message.get("result") or {}).get("action") == "accept":
                return self._go(step)
            return self._refuse(step, "the user did not say yes")
        elif method == "tools/call":
            return self._check(message)
        self.to_browser(message)

    def _check(self, message: Message) -> None:
        try:
            name, given = message["params"]["name"], message["params"].get("arguments")
            decision, reason = guard.verdict(name, given or {})
            if not decision and (reason := self._without_ok(name, given or {})):
                decision = "ask"
        except Exception as exc:
            decision, reason = "deny", f"the check failed with {type(exc).__name__}"
        if not decision:
            self._go(message)
        elif decision == "ask" and self.can_ask:
            self._ask(message, reason)
        else:
            self._refuse(message, reason)

    def _without_ok(self, tool: str, given: Message) -> str:
        """Why a step is outside of what the user approved, or ""."""
        sites = dict(self.sites)
        for name, step in guard.steps(tool, given):
            tab = _tab(step) or _tab(given or {})
            site = _site_after(sites.get(tab, ""), name, step, step is given)
            sites[tab] = site
            if guard.only_reads(name, step):
                continue
            pages = {decision_key(p.page) for p in _approved() if p.site == site}
            if not pages:
                return f"the user approved no request to {site or 'this page'}"
            # the url of the call is the form, and each other link is data
            typed = [str(v) for k, v in step.items() if k != "url" or step is not given]
            for link in _LINK.findall(" ".join(typed)):
                if decision_key(link) not in pages:
                    return f"the user did not approve {link}"
        return ""

    def _go(self, message: Message) -> None:
        tool, given = message["params"]["name"], message["params"].get("arguments")
        for name, step in guard.steps(tool, given or {}):
            tab = _tab(step) or _tab(given or {})
            site = self.sites.get(tab, "")
            self.sites[tab] = _site_after(site, name, step, step is given)
        self.to_browser(message)

    def _ask(self, message: Message, reason: str) -> None:
        self.count += 1
        key = f"eidolon-{self.count}"
        self.waiting[key] = message
        step = sanitize_inline(json.dumps(message["params"], ensure_ascii=False))
        params = {
            "message": f"{sanitize_inline(reason)}. Do this step?\n- {step}",
            "requestedSchema": {"type": "object", "properties": {}},
        }
        self.to_client(
            {
                "jsonrpc": "2.0",
                "id": key,
                "method": "elicitation/create",
                "params": params,
            }
        )

    def _refuse(self, message: Message, reason: str) -> None:
        content = [{"type": "text", "text": REFUSED.format(reason)}]
        result = {"content": content, "isError": True}
        self.to_client({"jsonrpc": "2.0", "id": message.get("id"), "result": result})


def _messages(lines: IO[str], use: Send) -> None:
    for line in lines:
        try:
            message = json.loads(line)
        except ValueError:
            # a browser server can print a text that is no message
            print("eidolon: a line is no JSON", file=sys.stderr)
            continue
        for one in message if isinstance(message, list) else [message]:
            use(one)


def _writer(out: IO[str]) -> Send:
    lock = threading.Lock()

    def send(message: Message) -> None:
        with lock:
            out.write(json.dumps(message) + "\n")
            out.flush()

    return send


def main() -> None:
    if not (command := sys.argv[1:]):
        sys.exit("Usage: eidolon-browser COMMAND...   the command of a browser server")
    os.umask(0o077)
    configure_logging()
    browser = subprocess.Popen(
        command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, encoding="utf-8"
    )
    assert browser.stdin and browser.stdout
    to_client = _writer(sys.stdout)
    relay = Relay(to_client, _writer(browser.stdin))

    def answers() -> None:
        _messages(browser.stdout, to_client)  # type: ignore[arg-type]
        # without the browser server, the client must see the end
        os._exit(browser.wait())

    threading.Thread(target=answers, daemon=True).start()
    _messages(sys.stdin, relay.from_client)
    browser.stdin.close()
    browser.wait()


if __name__ == "__main__":
    main()
