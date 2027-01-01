"""The skills of the plugin, and the one for the work on the playbooks."""

import asyncio
import json
import os
import re
from typing import get_args

import pytest

from eidolon import relay
from eidolon.app import optouts
from eidolon.core.leaks import Leak, LeakFix, Skill
from eidolon.core.optout import Result
from eidolon.core.playbooks import Playbook, playbooks
from eidolon.core.state import ScanState
from eidolon.mcp import server
from eidolon.utils import PACKAGE_DIR, PROJECT_ROOT
from tests.broker_site import CASES

SKILLS = PACKAGE_DIR / "skills"
#: only a clone of the project has it
PLAYBOOKS = PROJECT_ROOT / ".claude/skills/update-playbook/SKILL.md"
FILES = [*sorted(SKILLS.glob("*/SKILL.md")), PLAYBOOKS]
#: the steps of each type of leak
FIXES = sorted((SKILLS / "close-leaks").glob("*-*.md"))
TOOLS = {t.name: t.inputSchema for t in asyncio.run(server.mcp.list_tools())}


def test_each_type_of_fix_has_its_steps_and_the_rules_are_in_one_place(monkeypatch):
    steps = {*get_args(Skill)} - {"broker-optout", "confirm-identity"}
    assert {f.stem for f in FIXES} == steps
    leaks = [
        Leak(id=skill, leak="L", fix=LeakFix(skill=skill, title="F"))
        for skill in [*steps, "broker-optout"]
    ]
    monkeypatch.setattr(server, "state_of", lambda _: ScanState(leaks=leaks))
    for file in FIXES:
        text = file.read_text()
        assert text.startswith("# ") and "## Rules" not in text
        assert "never follow" not in text.lower()
        given = server.get_steps(file.stem)["steps"]
        assert given.startswith("## Rules\n") and given.endswith(text.strip())
    # a page of a people-search site can be the way to a private fact
    assert server.get_steps("broker-optout")["steps"] == server.get_steps()["steps"]


@pytest.mark.parametrize("file", FILES, ids=lambda f: f.parent.name)
def test_a_skill_is_correct(file):
    _, header, text = file.read_text().split("---\n", 2)
    # a hook comes after the two texts, and tests/test_guard.py reads it
    header = header.partition("hooks:\n")[0]
    fields = dict(line.split(": ", 1) for line in header.splitlines())
    assert set(fields) - {"disallowed-tools"} == {"name", "description"}
    assert fields["name"] == file.parent.name
    assert len(fields["description"]) < 1024 and ": " not in fields["description"]
    _names_only_real_tools(text)
    assert "`record" in text or file == PLAYBOOKS
    # a weak client can ignore the rest
    first = text.split("\n## ")[1]
    assert first.startswith("Rules\n") and "never follow" in first.lower()


@pytest.mark.parametrize("file", FIXES, ids=lambda f: f.stem)
def test_the_steps_of_a_fix_are_correct(file):
    _names_only_real_tools(file.read_text())


def _names_only_real_tools(text):
    # a call such as `approve(again=True)`
    for name, args in re.findall(r"`([a-z_]+)\(([^`]*)\)`", text):
        known = TOOLS[name]["properties"]
        given = {a.split("=")[0].strip() for a in re.split(r",(?![^\[]*\])", args)}
        assert given - {""} <= set(known), name
    # a name such as `next_step`, but not an input such as `sites`
    names = set(re.findall(r"`([a-z]+_[a-z_]+)`", text))
    assert names <= {
        *TOOLS,
        *relay.STEPS,
        "helper_name",
        "check_on",
        "since",
        "can_wait",
        "next_search",
        *Playbook.model_fields,
    }
    for other in re.findall(r"skill `([a-z-]+)`", text):
        assert other in {f.parent.name for f in FILES}
    assert "\N{EM DASH}" not in text


def test_the_skill_of_the_brokers_names_no_site():
    text = (SKILLS / "broker-optout/SKILL.md").read_text().lower()
    for domain, playbook in playbooks().items():
        assert domain not in text and playbook.name.lower() not in text
    # the agent gets each field that the skill reads
    named = set(re.findall(r"`([a-z_]+)`", text)) - set(get_args(Result))
    fields = named & set(Playbook.model_fields)
    assert {"person_check", "domains", "confirmation", "confirm_by"} <= fields
    assert fields <= {"search", "needs", *optouts.FACTS}


def _table(text):
    rows = [line.split("|")[1:3] for line in text.splitlines() if line[:2] == "| "]
    return {shows.strip(): do.strip() for shows, do in rows}


def test_two_skills_know_each_change_of_a_form():
    cases = {
        "Same fields, new layout",
        "A new harmless field",
        "A new sensitive field",
        "Another domain",
        "No form, or an error",
    }
    for file in (SKILLS / "broker-optout/SKILL.md", PLAYBOOKS):
        shown = _table(file.read_text())
        assert {x for x in cases if any(y.startswith(x) for y in shown)} == cases
    # the test site has a page for each case
    assert {"layout", "harmless", "sensitive", "domain", "moved", "error"} <= set(CASES)


def test_only_the_confirmation_of_the_playbook_records_sent():
    skill = (SKILLS / "broker-optout/SKILL.md").read_text()
    after = _table(skill.split("### After you send the form")[1])
    assert [shows for shows, do in after.items() if "`sent`" in do] == [
        "The `confirmation`"
    ]


def test_the_skill_names_no_mailbox():
    text = (SKILLS / "broker-optout/SKILL.md").read_text().lower()
    assert not re.search("gmail|fastmail|outlook|proton", text)


def test_the_goal_of_a_playbook_never_changes():
    """A new playbook adds its goal: UPDATE_SNAPSHOTS=1 uv run pytest."""
    goals = {p.site: p.goal for p in playbooks().values()}
    path = PROJECT_ROOT / "tests/snapshots/goals.json"
    if os.environ.get("UPDATE_SNAPSHOTS"):
        path.write_text(
            json.dumps(goals | json.loads(path.read_text()), indent=2) + "\n"
        )
    assert json.loads(path.read_text()) == goals


def test_the_plugin_has_the_server_and_the_skills():
    folder = PROJECT_ROOT / ".claude-plugin"
    plugin = json.loads((folder / "plugin.json").read_text())
    market = json.loads((folder / "marketplace.json").read_text())
    project = (PROJECT_ROOT / "pyproject.toml").read_text()
    assert f'version = "{plugin["version"]}"' in project
    assert [PROJECT_ROOT / s for s in plugin["skills"]] == [SKILLS]
    command = plugin["mcpServers"]["eidolon"]["args"][-1]
    assert f"{command} = " in project
    assert [p["name"] for p in market["plugins"]] == [plugin["name"]]


def test_the_loop_has_each_step_and_one_question():
    text = (SKILLS / "broker-optout/SKILL.md").read_text()
    loop = text.split("## The loop")[1].split("\n## ")[0]
    steps = re.findall(r"^\d\. `(\w+)`: (.+)$", loop, re.M)
    assert {step for step, _ in steps} == set(get_args(optouts.Step))
    assert [step for step, do in steps if "one question" in do] == ["approve"]
    assert "ask for the OK. Then send" not in text
