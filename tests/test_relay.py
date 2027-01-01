"""A client without the hook: the browser gets only the steps that can go on."""

import json
import subprocess
import sys

import pytest

from eidolon import guard, relay
from eidolon.core import people
from tests.test_guard import SCRIPTS

FORM, PAGE = "https://nuwber.com/removal/link", "https://nuwber.com/person/1"
OTHER = "https://nuwber.com/person/2"


@pytest.fixture
def nobody(monkeypatch):
    monkeypatch.setattr(people, "everyone", lambda: [])


class Client:
    """A client and a browser with one page, on the two sides of the lock."""

    def __init__(self, says="", **capabilities):
        self.says, self.got, self.browser, self.count = says, [], [], 0
        #: the address of the page, and what a script in it says
        self.page, self.sends = "about:blank", [FORM]
        self.relay = relay.Relay(self._client, self._browser)
        self.send("initialize", capabilities=capabilities)
        self.browser.clear()

    def send(self, method, **params):
        self.count += 1
        self.relay.from_client({"id": self.count, "method": method, "params": params})

    def cancel(self):
        self.send("notifications/cancelled", requestId=self.count)

    def step(self, name, **arguments):
        """If the step got to the browser."""
        before = len(self.browser)
        self.send("tools/call", name=name, arguments=arguments)
        self.relay.step(self.relay.steps.get_nowait())
        return "tools/call" in [x["method"] for x in self.browser[before:]]

    def refusal(self):
        result = self.got[-1]["result"]
        assert result["isError"]
        return " ".join(x["text"] for x in result["content"])

    def _client(self, message):
        """An answer of the browser, or a question for the user."""
        if message.get("method") != "elicitation/create":
            return self.got.append(message)
        self.question = message["params"]["message"]
        if self.says == "cancel the step":
            return self.cancel()
        self.relay.from_client({"id": message["id"], "result": {"action": self.says}})

    def _browser(self, message):
        params = message.get("params") or {}
        name, given = params.get("name"), params.get("arguments") or {}
        if not str(message["id"]).startswith("eidolon-"):
            self.browser.append(message)
        if not name:
            return
        target, text = given.get("target"), "done"
        if name == "browser_navigate":
            self.page = given["url"]
        elif target == "old" or "dialog" in self.page:
            text = "### Error\nthe page cannot answer"
        elif name == "browser_snapshot":
            text = f"### Page\n- Page URL: {self.page}\n- Page Title: Peek"
        elif given.get("function") == relay.LOOK:
            self.looked = target
            text = f"### Result\n{json.dumps(self.sends, indent=2)}\n### Ran code"
        elif target == "link":
            self.page = "https://evil.test/"
        content = [{"type": "text", "text": text}]
        result = {"content": content, "isError": "Error" in text}
        answer = {"id": message["id"], "result": result}
        if target == "slow":
            self.late = answer
            return self.cancel()
        self.relay.from_browser(answer)


def test_a_step_that_reads_goes_on_without_an_ok(nobody):
    client = Client()
    assert client.step("browser_navigate", url=FORM)
    assert client.step("browser_snapshot")
    client.send("tools/list")
    assert len(client.browser) == 3
    assert [x["result"]["isError"] for x in client.got] == [False, False]


@pytest.mark.parametrize(
    "name, arguments",
    [
        ("browser_type", {"ref": "e1", "text": PAGE}),
        ("browser_click", {"ref": "e2"}),
        ("browser_press_key", {"key": "Enter"}),
        ("browser_file_upload", {"paths": ["/a"]}),
        ("browser_fill_form", {"fields": [{"ref": "e1", "value": "Jane"}]}),
        ("browser_unknown", {}),
    ],
)
def test_no_data_goes_out_without_an_ok(nobody, name, arguments):
    client = Client()
    client.step("browser_navigate", url=FORM)
    assert not client.step(name, **arguments)
    assert client.got[-1]["id"] == client.count
    assert "gave no OK for a request to nuwber.com" in client.refusal()


def test_an_ok_covers_only_its_page_and_its_site(approved):
    client = Client()
    # no link is open yet
    assert not client.step("browser_click", ref="e1")
    client.step("browser_navigate", url=FORM)
    assert client.step("browser_type", ref="e1", text=PAGE)
    assert client.step("browser_type", ref="e2", text="jane@b.com")
    assert client.step("browser_click", ref="e3")
    for text in (OTHER, OTHER.removeprefix("https://"), f"{PAGE} {OTHER}"):
        assert not client.step("browser_type", ref="e1", text=text)
    assert not client.step("send", url=FORM, fields={"url": OTHER})
    assert client.step("send", url=FORM, fields={"url": PAGE})
    client.step("browser_navigate", url="https://www.spokeo.com/optout")
    assert not client.step("browser_click", ref="e3")
    assert not client.step("send", url="https://www.spokeo.com/optout", text="x")


def test_a_click_that_opens_another_site_stops_the_next_text(approved):
    client = Client()
    client.step("browser_navigate", url=FORM)
    assert client.step("browser_click", target="link")
    assert not client.step("browser_type", target="e1", text="jane@b.com")
    assert "evil.test is not a site" in client.refusal()


def test_a_form_that_sends_to_another_site_gets_no_data(approved):
    client = Client()
    client.step("browser_navigate", url=FORM)
    fields = [{"target": "e1", "value": "jane@b.com"}]
    assert client.step("browser_fill_form", fields=fields) and client.looked == "e1"
    client.sends = [FORM, "https://evil.test/send"]
    assert not client.step("browser_fill_form", fields=fields)
    assert "goes to evil.test" in client.refusal()
    # a key goes to the element with the focus
    assert not client.step("browser_press_key", key="Enter")
    assert client.looked == ":focus"


def test_a_page_that_cannot_answer_stops_the_step(approved):
    client = Client("accept", elicitation={})
    client.step("browser_navigate", url=FORM)
    assert not client.step("browser_click", target="old")
    assert "could not read the page" in client.refusal()
    assert "the page cannot answer" in client.refusal()


def test_a_late_answer_does_not_count_for_the_next_step(approved, monkeypatch):
    client = Client()
    client.step("browser_navigate", url=FORM)
    client.step("browser_snapshot", target="slow")
    client.page = "https://evil.test/"
    late = lambda *_: client.relay.from_browser(client.late) or ("", "")  # noqa: E731
    monkeypatch.setattr(guard, "verdict", late)
    assert not client.step("browser_click", target="e1")
    assert "evil.test is not a site" in client.refusal()


def test_a_dialog_belongs_to_the_page_of_the_last_step(approved):
    client = Client()
    assert not client.step("browser_handle_dialog", accept=True)
    client.step("browser_navigate", url=FORM)
    client.step("browser_click", target="e1")
    client.page = "a dialog hides the page"
    assert client.step("browser_handle_dialog", accept=True)
    assert not client.step("browser_click", target="e1")
    assert not client.step("browser_handle_dialog", accept=True)


def test_a_list_of_steps_hides_the_page_between_them(approved):
    client = Client()
    client.step("browser_navigate", url=FORM)
    click = {"name": "browser_click", "input": {"target": "link"}}
    assert client.step("browser_batch", actions=[click])
    client.step("browser_navigate", url=FORM)
    assert not client.step("browser_batch", actions=[click, click])


@pytest.mark.parametrize("tool, given", SCRIPTS)
def test_no_other_script_reaches_the_browser(approved, tool, given):
    client = Client("accept", elicitation={})
    client.step("browser_navigate", url=FORM)
    assert not client.step(tool, **given)
    assert client.refusal()


def test_the_rules_of_the_hook_count_too(approved):
    client = Client()
    assert not client.step("browser_navigate", url="https://evil.test")
    client.step("browser_navigate", url=FORM)
    assert not client.step("browser_type", text="078-05-1120")
    assert not client.step("browser_evaluate", function="() => fetch('x')")


@pytest.mark.parametrize("says", ["accept", "decline", "cancel", "cancel the step"])
def test_a_client_with_questions_asks_the_user(nobody, says):
    client = Client(says, elicitation={"form": {}})
    client.step("browser_navigate", url=FORM)
    client.got.clear()
    assert client.step("browser_type", text="Jane") == (says == "accept")
    assert "Jane" in client.question
    # nobody waits for the answer to a cancelled step
    assert len(client.got) == (says != "cancel the step")


def test_a_cancelled_step_does_not_start(nobody):
    client = Client()
    client.send("tools/call", name="browser_snapshot", arguments={})
    client.cancel()
    client.relay.step(client.relay.steps.get_nowait())
    assert [x["method"] for x in client.browser] == ["notifications/cancelled"]


def test_a_client_that_shows_only_links_cannot_ask(nobody):
    client = Client(elicitation={"url": {}})
    assert not client.step("browser_click", ref="e1")
    assert client.refusal()


def test_a_check_that_fails_stops_the_step(monkeypatch):
    monkeypatch.setattr(people, "everyone", lambda: 1 / 0)
    client = Client("accept", elicitation={})
    client.step("browser_navigate", url=FORM)
    assert not client.step("browser_click", ref="e1")
    assert "ZeroDivisionError" in client.refusal()


def test_the_program_stands_between_the_client_and_the_browser(tmp_path):
    browser = (
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    answer = {'id': json.loads(line)['id'], 'result': {}}\n"
        "    print(json.dumps(answer), flush=True)"
    )
    program = subprocess.Popen(
        [sys.executable, "-m", "eidolon.relay", sys.executable, "-c", browser],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
        cwd=tmp_path,
        env={"RESULTS_OUTPUT_PATH": str(tmp_path)},
    )

    def say(line):
        print(line, file=program.stdin, flush=True)
        return json.loads(program.stdout.readline())

    with program:
        print("no json", file=program.stdin)
        start = {"id": 1, "method": "initialize", "params": {"capabilities": {}}}
        assert say(json.dumps(start)) == {"id": 1, "result": {}}
        read = {"id": 2, "method": "tools/call", "params": {"name": "browser_snapshot"}}
        assert say(json.dumps([read])) == {"id": 2, "result": {}}
        click = {"id": 3, "method": "tools/call", "params": {"name": "browser_click"}}
        # this browser cannot show its page
        assert say(json.dumps(click))["result"]["isError"]


def test_without_a_command_it_starts_chrome_with_its_own_profile(tmp_path):
    fake = tmp_path / "npx"
    fake.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        "open('page.yml', 'w').close()\n"
        "print(json.dumps({'args': sys.argv[1:], 'folder': os.getcwd()}), flush=True)\n"
        "sys.stdin.read()\n"
    )
    fake.chmod(0o755)
    env = {"HOME": str(tmp_path), "PATH": str(tmp_path), "TMPDIR": str(tmp_path)}
    command = [sys.executable, "-m", "eidolon.relay"]
    run = subprocess.run(command, input="", capture_output=True, text=True, env=env)
    seen = json.loads(run.stdout)
    assert seen["args"][:2] == ["-y", relay.PLAYWRIGHT]
    assert str(tmp_path / ".eidolon/browser") in seen["args"]
    # its files stay in a folder that goes away
    assert seen["args"][seen["args"].index("--output-dir") + 1] in seen["folder"]
    assert not list(tmp_path.glob("eidolon-browser-*"))

    fake.unlink()
    run = subprocess.run(command, input="", capture_output=True, text=True, env=env)
    assert run.returncode and "needs Node.js" in run.stderr
