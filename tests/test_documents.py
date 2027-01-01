"""Each command that a document prints works."""

import re
import shlex
from pathlib import Path

import anyio

from eidolon import config, fix
from eidolon import main as cli
from eidolon.mcp import server

ROOT = Path(__file__).resolve().parents[1]
GUIDES = [ROOT / "README.md", ROOT / "docs/SETUP_CHECKLIST.md", ROOT / "CLAUDE.md"]
#: the words that went: a person, a page, a request, an OK and a leak have one name
OLD_WORDS = re.compile(
    r"\b(?:targets?|subjects?|opt[- ]outs?|removals?|submissions?|approvals?|assist|"
    r"findings?|human.checks?|probable|(?:a|one|each|several) records?)\b",
    re.I,
)


def _commands() -> list[str]:
    text = "\n".join(path.read_text() for path in GUIDES)
    return re.findall(r"uv run eidolon ([^#`>\n]+)", text)


def test_the_printed_commands_work():
    commands = _commands()
    assert len(commands) > 10
    for command in commands:
        words = shlex.split(command.strip().rstrip("):`"))
        if "--help" in words:
            continue
        parser = fix.build_parser() if words[0] in cli.COMMANDS else cli.build_parser()
        parser.parse_args(words)


def test_the_guides_agree_with_the_code():
    readme, setup, agents = (path.read_text() for path in GUIDES)
    for text in (readme, setup, agents):
        assert not re.search(
            "ollama|langgraph|pdf|spiderfoot|dehashed_email", text, re.I
        )
    for tool in anyio.run(server.mcp.list_tools):
        assert f"`{tool.name}`" in readme
    for skill in (ROOT / "eidolon/skills").glob("*/SKILL.md"):
        assert f"`{skill.parent.name}`" in readme
    for key in config.SOURCE_KEYS:
        assert f"`{key}`" in setup or key in setup


def test_one_thing_has_one_name():
    skills = (ROOT / "eidolon/skills").rglob("*.md")
    texts = [x for x in skills if x.parent.name != "sites" or x.stem == "README"]
    pages = (ROOT / "tests/snapshots").glob("*_status.md")
    for path in [*GUIDES[:2], *texts, *pages, ROOT / "tests/snapshots/instructions.md"]:
        assert OLD_WORDS.findall(path.read_text()) == [], path


def test_each_path_in_the_guides_exists():
    for path in GUIDES:
        text = path.read_text()
        links = re.findall(r"\]\((?!https?:|#)([^)#]+)", text)
        assert all((path.parent / link).exists() for link in links), links
    named = re.findall(
        r"`((?:eidolon|bin|tests|docs|\.githooks|\.github|\.claude-plugin)/[\w./-]*)`",
        text,
    )
    assert len(named) > 20
    assert [name for name in named if not (ROOT / name).exists()] == []
