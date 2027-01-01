"""The browser of eidolon: Playwright MCP behind a lock that checks each step.

eidolon-browser              Chrome with a profile of its own
eidolon-browser COMMAND...   another browser server with the same tools and answers
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
from collections.abc import Callable
from queue import Queue
from typing import IO, Any
from urllib.parse import urlsplit

from eidolon import config, guard
from eidolon.core.logging import configure_logging
from eidolon.core.playbooks import playbook_of
from eidolon.report.sanitize import sanitize_inline

#: a fixed version, because the lock reads its answers
PLAYWRIGHT = "@playwright/mcp@0.0.88"
Message = dict[str, Any]
Send = Callable[[Message], None]
#: the address of the frame of an element, and each address that its form sends to.
#: without an element, each form of the page counts
LOOK = (
    "(e) => [location.href,"
    " ...(e ? [e.form || e.closest('form')] : [...document.forms])"
    ".filter((form) => form).flatMap((form) => [form, ...form.elements])"
    ".map((x) => x.getAttribute('formaction') || x.getAttribute('action'))"
    ".filter((to) => to && !/^\\s*javascript:/i.test(to))"
    ".map((to) => new URL(to, document.baseURI).href)]"
)
REFUSED = (
    "eidolon stopped this step: {}. Do not try it in another way. A site gets data "
    "only after the OK of the user for the batch: see next_step."
)
UNSEEN = (
    "eidolon could not read the page before this step, so the step did not start. "
    "The browser says:"
)


class _Cancelled(Exception):
    """The client does not wait for the step any more."""


class _Unseen(Exception):
    """The browser did not show the page."""


class Relay:
    """It does one step at a time, because it reads the page before the step."""

    def __init__(self, to_client: Send, to_browser: Send) -> None:
        self.to_client, self.to_browser = to_client, to_browser
        self.can_ask = False
        self.steps: Queue[Message] = Queue()
        self.cancelled: set[Any] = set()
        self.lock = threading.Lock()
        #: the step of now, the answer that it waits for, and where this answer goes
        self.now: Any = None
        self.awaited: tuple[Send, Any] | None = None
        self.answers: Queue[Message | None] = Queue()
        #: the site of the last page that the lock read
        self.site = ""
        self.count = 0

    def from_client(self, message: Message) -> None:
        method, given = message.get("method"), message.get("params") or {}
        if method == "tools/call":
            return self.steps.put(message)
        if method == "initialize":
            way = (given.get("capabilities") or {}).get("elicitation")
            self.can_ask = way is not None and (not way or "form" in way)
        elif method == "notifications/cancelled":
            with self.lock:
                self.cancelled.add(given.get("requestId"))
                if given.get("requestId") == self.now:
                    self.answers.put(None)
        if not self._is_awaited(self.to_client, message):
            self.to_browser(message)

    def from_browser(self, message: Message) -> None:
        if not self._is_awaited(self.to_browser, message):
            self.to_client(message)

    def _is_awaited(self, asked: Send, message: Message) -> bool:
        """If a message answers our call. It goes to the step that waits for it."""
        if "method" in message:
            return False
        with self.lock:
            if self.awaited == (asked, message.get("id")):
                self.awaited = None
                self.answers.put(message)
                return True
        # an answer that nobody waits for any more
        return str(message.get("id")).startswith("eidolon-")

    def _call(self, send: Send, message: Message) -> Message:
        self.awaited = (send, message["id"])
        send(message)
        if (answer := self.answers.get()) is None:
            raise _Cancelled
        return answer

    def _ask(self, send: Send, method: str, **params: Any) -> Message:
        """A call of our own. Returns its result."""
        self.count += 1
        key = f"eidolon-{self.count}"
        call = {"jsonrpc": "2.0", "id": key, "method": method, "params": params}
        return self._call(send, call)["result"]

    def work(self) -> None:
        while True:
            self.step(self.steps.get())

    def step(self, message: Message) -> None:
        """Do one step of the client, or refuse it."""
        with self.lock:
            # a late answer to the step before must not count
            self.now, self.answers, self.awaited = message.get("id"), Queue(), None
            if self.now in self.cancelled:
                return
        try:
            params = message["params"]
            decision, reason = self._check(params["name"], params.get("arguments"))
            if decision == "ask" and self.can_ask:
                decision = "" if self._says_yes(params, reason) else "deny"
                reason = "the user did not say yes"
            if decision:
                return self._refuse(message, REFUSED.format(reason))
            self.to_client(self._call(self.to_browser, message))
        except _Cancelled:
            return
        except _Unseen as exc:
            self._refuse(message, UNSEEN, *exc.args)
        except Exception as exc:
            problem = f"the check failed with {type(exc).__name__}"
            self._refuse(message, REFUSED.format(problem))

    def _check(self, tool: str, given: Message | None) -> tuple[str, str]:
        given = given or {}
        decision, reason = guard.verdict(tool, given)
        steps = list(guard.steps(tool, given))
        if decision or all(guard.only_reads(name, step) for name, step in steps):
            return decision, reason
        if len(steps) > 1:
            return "deny", "only one step at a time can type or click"
        name, step = steps[0]
        # a dialog hides the page, and it belongs to the page of the last step
        if name != "browser_handle_dialog" or step.get("promptText"):
            self.site = ""
            if reason := self._look(step):
                return "ask", reason
        reason = guard.without_ok(step, step is given, self.site)
        return "ask" if reason else "", reason

    def _look(self, step: Message) -> str:
        """Why the open page must not get the data of a step, or ""."""
        # the browser names the page: a script of the page can lie about it
        seen = self._browse("browser_snapshot")
        page = re.findall(r"^- Page URL: (.*)", seen, re.M)[0]
        host = urlsplit(page).hostname or page
        playbook = playbook_of(host)
        if not playbook or not playbook.owns(page):
            return f"{host} is not a site of a playbook"
        fields = step.get("fields")
        for one in fields if isinstance(fields, list) else [step]:
            element = {k: one[k] for k in ("target", "ref") if k in one}
            if "key" in one:
                element = {"target": ":focus"}
            seen = self._browse("browser_evaluate", function=LOOK, **element)
            result = seen.partition("### Result\n")[2]
            for address in json.JSONDecoder().raw_decode(result)[0]:
                if not playbook.owns(address):
                    return f"the data goes to {urlsplit(address).hostname or address}"
        self.site = playbook.site
        return ""

    def _browse(self, name: str, **given: Any) -> str:
        """Use a tool of the browser. Returns the text of the answer."""
        call = {"name": name, "arguments": given}
        result = self._ask(self.to_browser, "tools/call", **call)
        if result.get("isError"):
            raise _Unseen(*result["content"])
        return result["content"][0]["text"]

    def _says_yes(self, params: Message, reason: str) -> bool:
        step = sanitize_inline(json.dumps(params, ensure_ascii=False))
        answer = self._ask(
            self.to_client,
            "elicitation/create",
            message=f"{sanitize_inline(reason)}. Do this step?\n- {step}",
            requestedSchema={"type": "object", "properties": {}},
        )
        return answer.get("action") == "accept"

    def _refuse(self, message: Message, text: str, *more: Message) -> None:
        result = {"content": [{"type": "text", "text": text}, *more], "isError": True}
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


def _command(files: str) -> list[str]:
    """Chrome with its own profile. Its other files go to ``files``."""
    if not (npx := shutil.which("npx")):
        sys.exit("eidolon-browser needs Node.js: https://nodejs.org")
    profile = ["--browser", "chrome", "--user-data-dir", str(config.HOME / "browser")]
    # no file has a page of the person, and no upload takes a file of the user
    private = ["--output-dir", files, "--ignore-roots", "--snapshot-mode", "none"]
    quiet = ["--codegen", "none", "--no-webmcp"]
    return [npx, "-y", PLAYWRIGHT, *profile, *private, *quiet]


def main() -> None:
    os.umask(0o077)
    configure_logging()
    files = tempfile.mkdtemp(prefix="eidolon-browser-")
    given = sys.argv[1:]
    browser = subprocess.Popen(
        given or _command(files),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        encoding="utf-8",
        cwd=None if given else files,
    )
    assert browser.stdin and browser.stdout
    relay = Relay(_writer(sys.stdout), _writer(browser.stdin))

    def answers() -> None:
        _messages(browser.stdout, relay.from_browser)  # type: ignore[arg-type]
        code = browser.wait()
        shutil.rmtree(files, ignore_errors=True)
        # without the browser server, the client must see the end
        os._exit(code)

    for work in (answers, relay.work):
        threading.Thread(target=work, daemon=True).start()
    _messages(sys.stdin, relay.from_client)
    browser.stdin.close()
    browser.wait()
    shutil.rmtree(files, ignore_errors=True)


if __name__ == "__main__":
    main()
