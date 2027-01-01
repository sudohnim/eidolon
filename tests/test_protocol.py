"""The MCP server as a program, over the real protocol."""

import json
import os
import re
import subprocess
import tomllib
from contextlib import asynccontextmanager

import anyio
import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.types import ElicitResult

from eidolon.utils import PACKAGE_DIR, PROJECT_ROOT

VERSIONS = (
    "import importlib.metadata as m, json;"
    "print(json.dumps([[d.name, d.version] for d in m.distributions()]))"
)


def _commands():
    """How Claude Code starts the server of the plugin, and the hook of the skill."""
    plugin = (PROJECT_ROOT / ".claude-plugin/plugin.json").read_text()
    server = json.loads(plugin)["mcpServers"]["eidolon"]
    skill = (PACKAGE_DIR / "skills/broker-optout/SKILL.md").read_text()
    hook = re.search(r"command: (\S+)\n +args: (\[.+\])\n", skill)
    for command in (
        [server["command"], *server["args"]],
        [hook[1], *json.loads(hook[2])],
    ):
        yield [x.replace("${CLAUDE_PLUGIN_ROOT}", str(PROJECT_ROOT)) for x in command]


SERVER, HOOK = _commands()
#: the same program and packages, but each source gives an invented result
INVENTED = [*SERVER[:-1], "python", str(PROJECT_ROOT / "tests/invented.py")]


@pytest.mark.parametrize("command", [SERVER, HOOK], ids=["server", "hook"])
def test_the_plugin_starts_with_the_packages_of_the_lock_file(command, tmp_path):
    locked = tomllib.loads((PROJECT_ROOT / "uv.lock").read_text())["package"]
    versions = {(p["name"], p["version"]) for p in locked}
    command = [*command[:-1], "python", "-c", VERSIONS]
    out = subprocess.run(command, cwd=tmp_path, capture_output=True, check=True).stdout
    installed = {(re.sub(r"[-_.]+", "-", n).lower(), v) for n, v in json.loads(out)}
    assert len(installed) > 20 and installed - versions == set()


async def _call(session, tool, **args):
    result = await session.call_tool(tool, args)
    assert not result.isError, result.content
    return json.loads(result.content[0].text)


async def _wait(session, person):
    with anyio.fail_after(60):
        while True:
            run = await _call(session, "next_step", person=person)
            if run.get("scan") not in ("waiting", "running"):
                return run
            await anyio.sleep(0.1)


async def _user(context, params):
    """The user fills in the form of ``start``."""
    said = {"consent": "This is me", "email": "test@example.com"}
    said |= {"name": "John Smith", "state": "CA"}
    return ElicitResult(action="accept", content=said)


@asynccontextmanager
async def _client(command, folder):
    env = {"PATH": os.environ["PATH"], "HOME": str(folder)}
    env["RESULTS_OUTPUT_PATH"] = str(folder)
    server = StdioServerParameters(command=command[0], args=command[1:], env=env)
    async with (
        stdio_client(server) as pipes,
        ClientSession(*pipes, elicitation_callback=_user) as session,
    ):
        started = await session.initialize()
        assert "next_step" in started.instructions
        yield session


async def _start(folder):
    async with _client(SERVER, folder) as session:
        empty = await session.call_tool("status")
        assert "there is no person yet" in empty.content[0].text


async def _use(folder):
    async with _client(INVENTED, folder) as session:
        person = (await _call(session, "start"))["person"]
        scan = await _call(session, "scan")
        assert scan["person"] == person
        assert "scan" not in await _wait(session, person)

        page = (await session.call_tool("status")).content[0].text
        leak = re.search(r" \| ([0-9a-f]{6}) \|$", page, re.M)[1]
        fix = await _call(session, "get_steps", leak=leak)
        assert fix["leak"]["status"] == "open"
        assert fix["steps"].startswith("## Rules")
        run = await _call(session, "record", person=person, leaks={leak: "done"})
        assert run["changed"] == [f"{leak}: done"]

        await _call(session, "scan")
        assert "scan" not in await _wait(session, person)
        fix = await _call(session, "get_steps", leak=leak)
        assert fix["leak"]["status"] in ("done", "open")

        wrong = await session.call_tool("next_step", {"person": "nothing"})
        assert wrong.isError and "no person" in wrong.content[0].text


def test_the_command_of_the_plugin_starts_the_server(tmp_path):
    anyio.run(_start, tmp_path)


def test_a_client_can_scan_plan_answer_and_verify(tmp_path):
    anyio.run(_use, tmp_path)
