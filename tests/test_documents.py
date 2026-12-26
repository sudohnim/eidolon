"""Each command that a script or a document prints works."""

import re
import shlex
import subprocess
from pathlib import Path
from typing import get_args

import anyio

from eidolon import config, fix
from eidolon import main as cli
from eidolon.core.leaks import Skill
from eidolon.mcp import server

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = sorted((ROOT / "bin").glob("*.sh"))
GUIDES = [ROOT / "README.md", ROOT / "docs/SETUP_CHECKLIST.md", ROOT / "CLAUDE.md"]
FILES = [*GUIDES, *SCRIPTS]


def _commands() -> list[str]:
    text = "\n".join(path.read_text() for path in FILES)
    return re.findall(r"(?:uv run eidolon|\./bin/run\.sh) ([^#`\n]+)", text)


def test_the_printed_commands_work():
    commands = _commands()
    assert len(commands) > 10
    for command in commands:
        for quote in "\"'":  # the end of the echo that prints the command
            if command.count(quote) % 2:
                command = command.rstrip(quote)
        words = shlex.split(command.strip().rstrip("):`"))
        if "--help" in words:
            continue
        parser = (
            fix.build_parser() if words[0] in cli.AFTER_A_SCAN else cli._build_parser()
        )
        parser.parse_args(words)


def test_a_script_calls_no_old_program():
    for path in SCRIPTS:
        assert not re.search(
            "main\\.py|ollama|spiderfoot", path.read_text(), re.I
        ), path


def test_the_script_without_arguments_shows_the_usage():
    done = subprocess.run([ROOT / "bin" / "run.sh"], capture_output=True, text=True)
    assert done.returncode == 1 and "--authorized-by" in done.stdout


def test_the_guides_agree_with_the_code():
    readme, setup, agents = (path.read_text() for path in GUIDES)
    for text in (readme, setup, agents):
        assert not re.search(
            "ollama|langgraph|pdf|spiderfoot|dehashed_email", text, re.I
        )
    for tool in anyio.run(server.mcp.list_tools):
        assert f"`{tool.name}`" in readme
    for skill in get_args(Skill):
        assert f"`{skill}`" in readme
    for key in config.SOURCE_KEYS:
        assert f"`{key}`" in setup or key in setup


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
