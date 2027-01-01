"""A client without the hook: the browser gets only the steps that can go on."""

import json
import subprocess
import sys

import pytest

from eidolon.core import subjects
from eidolon.core.optout import OptOut
from eidolon.core.playbooks import version
from eidolon.relay import Relay
from tests.test_guard import SCRIPTS

FORM, PAGE = "https://nuwber.com/removal/link", "https://nuwber.com/person/1"
OTHER = "https://nuwber.com/person/2"


@pytest.fixture
def approved(monkeypatch):
    page = OptOut(
        site="nuwber.com", page=PAGE, status="approved", playbook=version("nuwber.com")
    )
    person = subjects.Subject(optouts=[page])
    monkeypatch.setattr(subjects, "everyone", lambda: [person])
    return page


@pytest.fixture
def nobody(monkeypatch):
    monkeypatch.setattr(subjects, "everyone", lambda: [])


class Client:
    def __init__(self, **capabilities):
        self.got, self.browser = [], []
        self.relay = Relay(self.got.append, self.browser.append)
        self.send("initialize", capabilities=capabilities)
        self.browser.clear()

    def send(self, method, **params):
        self.relay.from_client({"id": 1, "method": method, "params": params})

    def step(self, name, **arguments):
        """If the step got to the browser."""
        before = len(self.browser)
        self.send("tools/call", name=name, arguments=arguments)
        return len(self.browser) > before


def test_a_step_that_reads_goes_on_without_an_ok(nobody):
    client = Client()
    assert client.step("browser_navigate", url=FORM)
    assert client.step("browser_snapshot")
    client.send("tools/list")
    assert len(client.browser) == 3 and client.got == []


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
    [answer] = client.got
    assert answer["id"] == 1 and answer["result"]["isError"]
    assert "approved no request to nuwber.com" in answer["result"]["content"][0]["text"]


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


@pytest.mark.parametrize("name", ["browser_tabs", "browser_navigate_back"])
def test_after_a_move_the_site_is_not_known(approved, name):
    client = Client()
    client.step("browser_navigate", url=FORM)
    client.step(name, action="select")
    assert not client.step("browser_click", ref="e1")


def test_each_tab_has_its_own_site(approved):
    client = Client()
    client.step("navigate", url=FORM, tabId=1)
    client.step("navigate", url="https://www.spokeo.com/optout", tabId=2)
    client.step("tabs_context_mcp")
    click = {"action": "left_click", "coordinate": [1, 1]}
    assert client.step("computer", **click, tabId=1)
    assert not client.step("computer", **click, tabId=2)
    assert not client.step("computer", **click, tabId=3)
    assert client.step("fill_form", tabId=1, fields=[{"ref": "e1", "value": "Jane"}])
    batch = [{"name": "computer", "input": {**click, "tabId": n}} for n in (1, 2)]
    assert client.step("browser_batch", actions=batch[:1])
    assert not client.step("browser_batch", actions=batch)


@pytest.mark.parametrize("change", [{"playbook": "old"}, {"status": "found"}])
def test_an_old_ok_does_not_count(monkeypatch, approved, change):
    person = subjects.Subject(optouts=[approved.model_copy(update=change)])
    monkeypatch.setattr(subjects, "everyone", lambda: [person])
    client = Client()
    client.step("browser_navigate", url=FORM)
    assert not client.step("browser_click", ref="e1")


@pytest.mark.parametrize("tool, given", SCRIPTS)
def test_no_other_script_reaches_the_browser(approved, tool, given):
    client = Client(elicitation={})
    client.step("browser_navigate", url=FORM)
    assert not client.step(tool, **given)
    assert client.got[0]["result"]["isError"]


def test_the_rules_of_the_hook_count_too(approved):
    client = Client()
    assert not client.step("browser_navigate", url="https://evil.test")
    client.step("browser_navigate", url=FORM)
    assert not client.step("browser_type", text="078-05-1120")
    assert not client.step("browser_evaluate", function="() => fetch('x')")


@pytest.mark.parametrize(
    "answer, goes", [("accept", True), ("decline", False), ("cancel", False)]
)
def test_a_client_with_questions_asks_the_user(nobody, answer, goes):
    client = Client(elicitation={})
    client.step("browser_navigate", url=FORM)
    assert not client.step("browser_type", text="Jane")
    [asked] = client.got
    assert "Jane" in asked["params"]["message"]
    client.relay.from_client({"id": asked["id"], "result": {"action": answer}})
    assert (len(client.browser) == 2) == goes and len(client.got) == 2 - goes


def test_a_cancelled_step_does_not_go_on(nobody):
    client = Client(elicitation={"form": {}})
    client.step("browser_click", ref="e1")
    client.send("notifications/cancelled", requestId=1)
    client.browser.clear()
    asked = client.got[0]["id"]
    client.relay.from_client({"id": asked, "result": {"action": "accept"}})
    assert all(x.get("method") != "tools/call" for x in client.browser)


def test_a_client_that_shows_only_links_cannot_ask(nobody):
    client = Client(elicitation={"url": {}})
    client.step("browser_click", ref="e1")
    assert client.got[0]["result"]["isError"]


def test_a_check_that_fails_stops_the_step(monkeypatch):
    monkeypatch.setattr(subjects, "everyone", lambda: 1 / 0)
    client = Client(elicitation={})
    client.step("browser_navigate", url=FORM)
    assert not client.step("browser_click", ref="e1")
    assert client.got[0]["result"]["isError"]


def test_the_program_stands_between_the_client_and_the_browser(tmp_path):
    echo = "import sys\nfor x in sys.stdin: print(x, end='', flush=True)"
    calls = [
        {"id": 1, "method": "initialize", "params": {"capabilities": {}}},
        {"id": 2, "method": "tools/call", "params": {"name": "browser_click"}},
        [{"id": 3, "method": "tools/call", "params": {"name": "browser_snapshot"}}],
    ]
    run = subprocess.run(
        [sys.executable, "-m", "eidolon.relay", sys.executable, "-c", echo],
        input="no json\n" + "\n".join(map(json.dumps, calls)),
        capture_output=True,
        text=True,
        cwd=tmp_path,
        env={"TEST_MODE": "true", "RESULTS_OUTPUT_PATH": str(tmp_path)},
    )
    rows = {x["id"]: x for x in map(json.loads, run.stdout.splitlines())}
    assert "result" in rows.pop(2) and rows == {1: calls[0], 3: calls[2][0]}
