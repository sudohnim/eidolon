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
            status = await _call(session, "scan_status", person=person)
            if status["status"] not in ("waiting", "running"):
                return status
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
        assert "get_plan" in started.instructions
        yield session


async def _start(folder):
    async with _client(SERVER, folder) as session:
        empty = await session.call_tool("status")
        assert "there is no person yet" in empty.content[0].text


async def _use(folder):
    async with _client(INVENTED, folder) as session:
        await _call(session, "start")
        scan = await _call(session, "scan")
        done = await _wait(session, scan["person"])
        assert done["status"] == "done", done

        plan = await _call(session, "get_plan", person=scan["person"])
        leak = next(x for x in plan["leaks"] if x["status"] == "open")
        steps = await session.call_tool("get_steps", {"skill": leak["fix"]["skill"]})
        assert steps.content[0].text.startswith("## Rules")
        plan = await _call(
            session, "update_plan", person=scan["person"], done=[leak["id"]]
        )
        [after] = [x for x in plan["leaks"] if x["id"] == leak["id"]]
        assert after["status"] == "done"

        again = await _call(session, "scan")
        assert (await _wait(session, again["person"]))["status"] == "done"
        plan = await _call(session, "get_plan")
        assert leak["id"] in {x["id"] for x in plan["leaks"]}

        wrong = await session.call_tool("get_plan", {"person": "nothing"})
        assert wrong.isError and "no person" in wrong.content[0].text


def test_the_command_of_the_plugin_starts_the_server(tmp_path):
    anyio.run(_start, tmp_path)


def test_a_client_can_scan_plan_answer_and_verify(tmp_path):
    anyio.run(_use, tmp_path)
