"""The browser gets only the steps that can go on, and the client sees no value."""

import json
import subprocess
import sys
from datetime import date, datetime, timedelta, timezone

import pytest

from eidolon import guard, relay
from eidolon.app.optouts import SiteResult
from eidolon.core import people
from eidolon.core.optout import OptOut
from eidolon.core.pages import SeenPage
from eidolon.mcp import server
from tests import invented
from tests.invented import JANE, ME
from tests.test_guard import UNKNOWN

FORM, PAGE = "https://nuwber.com/removal/link", "https://nuwber.com/person/1"
OTHER = "https://nuwber.com/person/2"
EMAIL = "{{41ab.email}}"
LAST_WEEK = datetime.now(timezone.utc) - timedelta(days=7)


@pytest.fixture
def nobody(monkeypatch):
    monkeypatch.setattr(people, "everyone", lambda: [])


class Client:
    """A client and a browser with one page, on the two sides of the lock."""

    def __init__(self, says="", **capabilities):
        self.says, self.got, self.browser, self.count = says, [], [], 0
        #: the address of the page, and what a script in it says
        self.page, self.sends = "about:blank", [FORM]
        self.element = {"type": "", "options": [], "text": ""}
        #: what the page shows
        self.body = ""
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
            text = f"### Page\n- Page URL: {self.page}\n### Snapshot\n{self.body}"
        elif given.get("function") == relay.LOOK:
            self.looked = target
            seen = {"to": self.sends, **self.element}
            text = f"### Result\n{json.dumps(seen, indent=2)}\n### Ran code"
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
        ("browser_press_key", {"key": "J"}),
        ("browser_file_upload", {"paths": ["/a"]}),
        ("browser_fill_form", {"fields": [{"ref": "e1", "value": "Jane"}]}),
        ("browser_select_option", {"ref": "e1", "values": ["NY"]}),
        ("browser_unknown", {}),
    ],
)
def test_no_data_goes_out_without_an_ok(nobody, name, arguments):
    client = Client()
    client.step("browser_navigate", url=FORM)
    assert not client.step(name, **arguments)
    assert client.got[-1]["id"] == client.count
    assert client.refusal().startswith("eidolon ")


def test_an_ok_covers_only_its_page_and_its_site(approved):
    client = Client()
    # no link is open yet
    assert not client.step("browser_click", ref="e1")
    client.step("browser_navigate", url=FORM)
    assert client.step("browser_type", ref="e1", text=PAGE)
    assert client.step("browser_type", ref="e2", text=EMAIL)
    assert client.step("browser_click", ref="e3")
    for text in (OTHER, OTHER.removeprefix("https://"), f"{PAGE} {OTHER}"):
        assert not client.step("browser_type", ref="e1", text=text)
    client.step("browser_navigate", url="https://www.spokeo.com/optout")
    assert not client.step("browser_click", ref="e3")
    assert not client.step("browser_type", ref="e3", text=EMAIL)


def test_a_click_that_opens_another_site_stops_the_next_text(approved):
    client = Client()
    client.step("browser_navigate", url=FORM)
    assert client.step("browser_click", target="link")
    assert not client.step("browser_type", target="e1", text=EMAIL)
    assert "evil.test is not a site" in client.refusal()


def test_a_form_that_sends_to_another_site_gets_no_data(approved):
    client = Client()
    client.step("browser_navigate", url=FORM)
    fields = [{"target": "e1", "value": EMAIL}]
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


@pytest.mark.parametrize("tool, given", UNKNOWN)
def test_no_other_tool_reaches_the_browser(approved, tool, given):
    client = Client("accept", elicitation={})
    client.step("browser_navigate", url=FORM)
    assert not client.step(tool, **given)
    assert client.refusal()


def test_the_rules_without_a_look_count_too(approved):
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
    assert client.step("browser_click", element="Jane") == (says == "accept")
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


def typed(client):
    return client.browser[-1]["params"]["arguments"]


def test_the_browser_gets_the_value_and_the_client_sees_the_name(approved):
    client = Client()
    client.step("browser_navigate", url=FORM)
    assert client.step("browser_type", target="e1", text=EMAIL)
    assert typed(client)["text"] == "jane@example.com"
    born = f"{date.today().year - 41}"
    client.body = (
        "JANE@example.com, 12 Oak Street, (518) 555-0123, +1 518 555 0123, 1/1/"
        f"{born}, January 1st, {born}, ?e=jane%40example.com&a=12%20Oak%20St, "
        "12 Oakley St, Albany, 15185550123456"
    )
    client.step("browser_snapshot")
    seen = client.got[-1]["result"]["content"][0]["text"].partition("Snapshot\n")[2]
    email, street, phone, day = (
        f"{{{{41ab.{x}}}}}" for x in ("email", "address", "phone", "birth_date")
    )
    assert seen == (
        f"{email}, {street}, {phone}, {phone}, {day}, {day}, ?e={email}&a={street}, "
        "12 Oakley St, Albany, 15185550123456"
    )
    assert not client.step("browser_take_screenshot")
    assert not client.step("browser_snapshot", filename="page.yml")
    client.body = "Albany"
    assert client.step("browser_take_screenshot")


def test_a_hidden_link_still_opens(approved):
    client = Client()
    client.step("browser_navigate", url=FORM)
    client.body = "- /url: /12-oak-st-albany"
    client.step("browser_snapshot")
    link = "https://nuwber.com/{{41ab.address}}-albany"
    assert client.step("browser_navigate", url=link)
    assert client.page == "https://nuwber.com/12-oak-st-albany"
    # no link takes a value that the page did not have
    assert not client.step("browser_navigate", url=f"https://nuwber.com/?q={EMAIL}")


@pytest.mark.parametrize(
    "text",
    [
        "jane@example.com",
        "Jane",
        "{{41ab.phone}}",
        "{{77cd.email}}",
        "{{41ab.unknown}}",
        f"{EMAIL} and more",
    ],
)
def test_no_other_text_goes_out(approved, text):
    client = Client("accept", elicitation={})
    client.step("browser_navigate", url=FORM)
    assert not client.step("browser_type", target="e1", text=text)
    fields = [{"target": "e1", "value": EMAIL}, {"target": "e2", "value": text}]
    assert not client.step("browser_fill_form", fields=fields)


def test_a_list_gets_the_option_of_the_value(approved):
    client = Client()
    client.step("browser_navigate", url=FORM)

    def choose(text, *options):
        client.element = {"type": "select-one", "options": options, "text": ""}
        if client.step("browser_select_option", target="e1", values=[text]):
            return typed(client)["values"][0]

    assert choose("{{41ab.state}}", ["Ohio", "1"], ["New York", "2"]) == "New York"
    # here the value of the option is the number before
    months = [["January", "0"], ["February", "1"]]
    assert choose("{{41ab.birth_month}}", *months) == "January"
    assert choose("{{41ab.state}}", ["Ohio", "1"]) is None
    assert choose("Agent", ["Agent", "1"]) == "Agent"
    # a detail goes in only by its name
    assert choose("New York", ["New York", "2"]) is None
    client.element = {"type": "date", "options": [], "text": ""}
    assert client.step("browser_type", target="e1", text="{{41ab.birth_date}}")
    assert typed(client)["text"] == JANE.birth_date


def test_only_a_site_that_sends_a_code_gets_one(approved, monkeypatch):
    client = Client()
    client.step("browser_navigate", url=FORM)
    assert not client.step("browser_type", target="e1", text="482915")
    page = relay.playbook_of("nuwber.com").model_copy(
        update={"confirm_by": "email code"}
    )
    monkeypatch.setattr(relay, "playbook_of", lambda _: page)
    assert client.step("browser_type", target="e1", text="482915")
    for text in ("Jane", "jane@example.com", "12 Oak St"):
        assert not client.step("browser_type", target="e1", text=text)


def test_before_the_ok_only_a_search_is_possible(monkeypatch):
    jane = people.Person(id="41ab", consent=ME, details=JANE)
    monkeypatch.setattr(people, "everyone", lambda: [jane])
    client = Client()
    client.step("browser_navigate", url="https://nuwber.com/")
    client.sends = ["https://nuwber.com/search"]
    for field in ("name", "first_name", "last_name", "city", "state"):
        assert client.step("browser_type", target="e1", text=f"{{{{41ab.{field}}}}}")
    assert client.step("browser_click", target="e2")
    assert client.step("browser_press_key", key="Enter")
    for text in (EMAIL, "{{41ab.birth_year}}", "Jane"):
        assert not client.step("browser_type", target="e1", text=text)
    client.element["text"] = "I agree"
    assert not client.step("browser_click", target="e2")
    client.element["text"] = ""
    client.step("browser_navigate", url=FORM)
    assert not client.step("browser_type", target="e1", text="{{41ab.name}}")
    assert not client.step("browser_click", target="e2")
    monkeypatch.setenv("EIDOLON_UNATTENDED", "true")
    client.step("browser_navigate", url="https://nuwber.com/")
    assert not client.step("browser_type", target="e1", text="{{41ab.name}}")


LONG = "\n".join(["- text: a list of other people"] * 20)


@pytest.mark.parametrize(
    "body, ends",
    [
        (f"{LONG} Jane R. Quackenbush", "sent"),
        (LONG, "gone"),
        ("Loading", "sent"),
        (f"{LONG} Are you a robot?", "sent"),
    ],
    ids=["name", "no name", "too short", "check"],
)
def test_the_second_search_needs_no_question(body, ends):
    """With a note of the browser and the result of the agent, the page is gone."""
    person = invented.tell().id
    invented.see(person, SeenPage(url=PAGE, name=JANE.name))
    sent = OptOut(site="nuwber.com", page=PAGE, status="sent", changed_at=LAST_WEEK)
    with people.edit(person) as one:
        one.optouts = [sent]
    client = Client()
    client.body = body
    client.step("browser_navigate", url=PAGE)
    server.record([SiteResult(site="nuwber.com", status="not found")], person)
    [page] = [x for x in people.load(person).optouts if x.page]
    # without a note, the user says if it is gone
    assert (page.status, bool(page.missing)) == (ends, ends == "sent")
