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
from datetime import datetime, timezone
from queue import Queue
from typing import IO, Any
from urllib.parse import urlsplit

from eidolon import config, guard
from eidolon.core import fields, people
from eidolon.core.logging import configure_logging
from eidolon.core.names import name_words
from eidolon.core.playbooks import Playbook, playbook_of, steps_for
from eidolon.core.request import decision_key
from eidolon.report.sanitize import sanitize_inline

#: a fixed version, because the lock reads its answers
PLAYWRIGHT = "@playwright/mcp@0.0.88"
Message = dict[str, Any]
Send = Callable[[Message], None]
#: where an element leads and sends its data, and what it is.
#: without an element, each form of the page counts
LOOK = (
    "(e) => ({to: [location.href,"
    " ...(e ? [e.form || e.closest('form')] : [...document.forms])"
    ".filter((form) => form).flatMap((form) => [form, ...form.elements])"
    ".map((x) => x.getAttribute('formaction') || x.getAttribute('action')),"
    " e?.closest('a')?.getAttribute('href')]"
    ".filter((to) => to && !/^\\s*(javascript|mailto|tel):/i.test(to))"
    ".map((to) => new URL(to, document.baseURI).href),"
    " type: e?.type || '',"
    " options: [...(e?.options || [])].map((o) => [o.label, o.value]),"
    " text: [e?.innerText, /submit|button/.test(e?.type) ? e.value : '',"
    " e?.getAttribute('aria-label')].join(' ').slice(0, 300)})"
)
#: the steps that can type or click. The lock refuses each tool that it does not know
STEPS = (
    *("browser_click", "browser_hover", "browser_type", "browser_fill_form"),
    *("browser_select_option", "browser_press_key", "browser_handle_dialog"),
)
#: a page or a button with one of these is no search
_BINDS = re.compile(
    r"opt.?out|remov|delet|suppress|do.?not.?sell|privacy|agree|accept|consent"
    r"|submit|sign.?(in|up)|log.?in|regist|pay|buy|subscri|robot|human",
    re.I,
)
#: a page that does not show if the person is still on the site
_BLOCKED = re.compile(
    r"captcha|robot|(you are|you're) human|access denied|unusual traffic"
    r"|too many requests|just a moment|blocked|log ?in to",
    re.I,
)
_ADDRESS = re.compile(r"https?://[^\s\"'<>)\\]+|(?<=/url: )[^\s\"\\]+")
REFUSED = (
    "eidolon stopped this step: {}. Do not try it in another way. A site gets data "
    "only after the OK of the user for the batch: see next_step."
)
BY_NAME = (
    "type only the names in `values` of next_step, such as {{1a2b3c4d.email}}, a page "
    "of the batch, or a text of the playbook"
)
AGAIN = "eidolon did not type this text: {}."
UNSEEN = (
    "eidolon could not read the page before this step, so the step did not start. "
    "The browser says:"
)


class _Cancelled(Exception):
    """The client does not wait for the step any more."""


class _Unseen(Exception):
    """The browser did not show the page."""


class _Stop(Exception):
    """("deny", "ask" or "again" for another text, and the reason)"""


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
        #: the links with a value of a person: as the client sees them -> as they are
        self.links: dict[str, str] = {}
        #: the pages of the people at the address that is open: (person, page)
        self.opened: list[tuple[str, str]] = []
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
        if self._is_awaited(self.to_browser, message):
            return
        if "method" in message:
            try:
                message = self._hide(message)
            except Exception as exc:
                print(
                    f"eidolon: a message is lost, {type(exc).__name__}", file=sys.stderr
                )
                return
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
            tool, given = params["name"], self._with_links(params.get("arguments"))
            try:
                given = self._check(tool, given)
            except _Stop as stop:
                decision, reason = stop.args
                if decision == "again":
                    return self._refuse(message, AGAIN.format(reason))
                if decision == "deny" or not self.can_ask:
                    return self._refuse(message, REFUSED.format(reason))
                if not self._says_yes(params, reason):
                    problem = "the user did not say yes"
                    return self._refuse(message, REFUSED.format(problem))
            filled = params | {"arguments": given}
            answer = self._call(self.to_browser, message | {"params": filled})
            self._note(tool, given, answer)
            self.to_client(self._hide(answer))
        except _Cancelled:
            return
        except _Unseen as exc:
            self._refuse(message, UNSEEN, *exc.args)
        except Exception as exc:
            problem = f"the check failed with {type(exc).__name__}"
            self._refuse(message, REFUSED.format(problem))

    def _check(self, tool: str, given: Message) -> Message:
        """The step with the values in it. Raises _Stop if it cannot start."""
        decision, reason = guard.verdict(tool, given)
        if decision:
            raise _Stop(decision, reason)
        if "filename" in given:
            raise _Stop("deny", "a file would keep the page")
        if guard.only_reads(tool, given):
            if fields.NAME.search(str(given.get("url"))):
                raise _Stop("deny", "a link gets no value of a person")
            if tool == "browser_take_screenshot" and self._shows_values():
                raise _Stop("deny", "the picture would show the details of the person")
            return given
        if tool not in STEPS or given.get("promptText"):
            raise _Stop("deny", f"eidolon cannot check {tool}")
        if tool == "browser_handle_dialog":
            # a dialog hides the page, and it belongs to the page of the last step
            if not any(page.site == self.site for _, page in guard.approved()):
                raise _Stop(
                    "ask", f"the user gave no OK for {self.site or 'this page'}"
                )
            return given
        return self._filled(tool, given)

    def _filled(self, tool: str, given: Message) -> Message:
        typed = tool in ("browser_type", "browser_fill_form", "browser_select_option")
        self.site = ""
        page, playbook = self._page("deny" if typed else "ask")
        one = _Form(page, playbook)

        def look(step: Message) -> Message:
            seen = self._look(step)
            for address in seen["to"]:
                if not playbook.owns(address):
                    host = urlsplit(address).hostname or address
                    raise _Stop("deny" if typed else "ask", f"the data goes to {host}")
            return seen

        if tool == "browser_fill_form":
            rows = [
                x | {"value": one.value(x["value"], look(x))} for x in given["fields"]
            ]
            given = given | {"fields": rows}
        elif tool == "browser_type":
            given = given | {"text": one.value(given["text"], look(given))}
        elif tool == "browser_select_option":
            seen = look(given)
            given = given | {"values": [one.value(x, seen) for x in given["values"]]}
        else:
            key = given.get("key", "Enter")
            if len(key) == 1 and key != " ":
                raise _Stop("again", BY_NAME)
            one.click(look(given if "key" not in given else {"target": ":focus"}))
        self.site = playbook.site
        return given

    def _page(self, decision: str) -> tuple[str, Playbook]:
        """The address of the open page, and its playbook."""
        # the browser names the page: a script of the page can lie about it
        page = _address(self._browse("browser_snapshot"))
        host = urlsplit(page).hostname or page
        playbook = playbook_of(host)
        if not playbook or not playbook.owns(page):
            raise _Stop(decision, f"{host} is not a site of a playbook")
        return page, playbook

    def _look(self, step: Message) -> Message:
        element = {k: step[k] for k in ("target", "ref") if k in step}
        seen = self._browse("browser_evaluate", function=LOOK, **element)
        result = seen.partition("### Result\n")[2]
        return json.JSONDecoder().raw_decode(result)[0]

    def _shows_values(self) -> bool:
        seen = self._browse("browser_snapshot")
        return fields.hider(people.everyone())(seen) != seen

    def _with_links(self, given: Message | None) -> Message:
        """A link that the client saw without a value gets this value again."""
        given = given or {}
        url = str(given.get("url", ""))
        if fields.NAME.search(url):
            for shown, link in self.links.items():
                if url.endswith(shown):
                    return given | {"url": url.removesuffix(shown) + link}
        return given

    def _hide(self, message: Message) -> Message:
        """The names in place of the values. A picture has no text."""
        hide = fields.hider(people.everyone())
        for link in _ADDRESS.findall(json.dumps(message, ensure_ascii=False)):
            if (shown := hide(link)) != link:
                self.links[shown] = link
        content = (message.get("result") or {}).get("content") or []
        pictures = {n: x for n, x in enumerate(content) if x.get("type") == "image"}
        out = hide(message)
        for n, picture in pictures.items():
            out["result"]["content"][n] = picture
        return out

    def _note(self, tool: str, given: Message, answer: Message) -> None:
        """Keep if a page of a person still has their name."""
        try:
            text = answer["result"]["content"][0]["text"]
            if url := given.get("url"):
                key = decision_key(url)
                self.opened = [
                    (one.id, page.page)
                    for one in people.everyone()
                    for page in one.optouts
                    if page.page and decision_key(page.page) == key
                ]
                if not self.opened:
                    return
                status = re.search(r"^- HTTP status: (\d+)", text, re.M)
                if status and status[1] not in ("404", "410"):
                    self.opened = []
                elif not status:
                    text = self._browse("browser_snapshot")
            elif not guard.only_reads(tool, given):
                self.opened = []
            elif tool != "browser_snapshot" or len(given):
                return
            for person, page in self.opened:
                _keep(person, page, text)
        except _Cancelled:
            raise
        except Exception as exc:
            print(f"eidolon: no note, {type(exc).__name__}", file=sys.stderr)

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
        if more:
            more = tuple(fields.hider(people.everyone())([*more]))
        result = {"content": [{"type": "text", "text": text}, *more], "isError": True}
        self.to_client({"jsonrpc": "2.0", "id": message.get("id"), "result": result})


class _Form:
    """What the open page can get: before the OK only a search, and then the batch."""

    def __init__(self, page: str, playbook: Playbook) -> None:
        self.playbook = playbook
        self.people = {one.id: one for one in people.everyone() if one.consent}
        self.batch = [x for x in guard.approved() if x[1].site == playbook.site]
        form = decision_key(page) == decision_key(playbook.optout)
        self.search = bool(self.people and playbook.search) and not (
            form or _BINDS.search(urlsplit(page).path)
        )

    def click(self, element: Message) -> None:
        about = " ".join([element["text"], *map(_path, element["to"][1:])])
        if not self.batch and (not self.search or _BINDS.search(about)):
            site = self.playbook.site
            raise _Stop("ask", f"the user gave no OK for a request to {site}")

    def value(self, text: str, element: Message) -> str:
        """What a field gets for a text of the client."""
        if text in ("true", "false") and element["type"] in ("checkbox", "radio"):
            self.click(element)
            return text
        out = rest = text
        pages = {decision_key(p.page) for _, p in self.batch if "page link" in p.fields}
        for link in guard.LINK.findall(text):
            full = link
            for one in self.people.values():
                full = fields.fill(one, full)
            if decision_key(full) not in pages:
                raise _Stop("deny", f"the user gave no OK for {link}")
            out, rest = out.replace(link, full), rest.replace(link, "")
        for found in fields.NAME.finditer(rest):
            out = out.replace(found[0], self._detail(found[1], found[2], element))
        rest = " ".join(fields.NAME.sub("", rest).split())
        if re.search(r"\w", rest) and not self._is_known(rest, element):
            raise _Stop("again", BY_NAME)
        return out

    def _detail(self, person: str, field: str, element: Message) -> str:
        given = {*fields.SEARCH} if self.search else set()
        for one, page in self.batch:
            if one.id == person:
                given |= {*fields.parts([*page.fields, *one.helper])}
        ways = []
        if field in given and person in self.people:
            ways = fields.forms(self.people[person].details).get(field, [])
        if not ways:
            raise _Stop("deny", f"no OK gives {field} to {self.playbook.site}")
        if element["type"] == "date":
            return ways[-1]
        if not (options := element["options"]):
            return ways[0]
        # the value of an option can be another number than its text
        for part in (0, 1):
            for way in ways:
                for option in options:
                    if option[part].strip().casefold() == way.casefold():
                        return option[0]
        raise _Stop("deny", f"the list has no option for {field}")

    def _is_known(self, text: str, element: Message) -> bool:
        """If a text is in the playbook, or is an option that is no detail."""
        if not self.batch:
            return False
        code = self.playbook.confirm_by == "email code"
        if code and re.fullmatch(r"(?=.*\d)[A-Za-z0-9-]{4,10}", text):
            return True
        steps = " ".join(" ".join(steps_for(self.playbook).values()).split())
        if text.casefold() in steps.casefold():
            return True
        details = {
            way.casefold()
            for one, _ in self.batch
            for ways in fields.forms(one.details).values()
            for way in ways
        }
        listed = text in [x.strip() for option in element["options"] for x in option]
        return listed and (text.isdigit() or text.casefold() not in details)


def _path(address: str) -> str:
    return urlsplit(address).path


def _address(seen: str) -> str:
    return re.findall(r"^- Page URL: (.*)", seen, re.M)[0]


def _keep(person: str, page: str, seen: str) -> None:
    """Note if the page shows the name, or nothing if nobody can know it."""
    body = seen.partition("### Snapshot")[2]
    with people.edit(person) as one:
        words, here = name_words(one.details.name), {*name_words(body)}
        for opened in one.optouts:
            site = playbook_of(opened.site)
            if opened.page != page or not site or not words:
                continue
            if body and {words[0], words[-1]} <= here:
                opened.absent = None
            elif "- HTTP status: 4" in seen or (
                len(body) > 200
                and site.owns(_address(seen))
                and not _BLOCKED.search(body)
            ):
                opened.absent = datetime.now(timezone.utc)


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
