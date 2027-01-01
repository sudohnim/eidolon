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

from eidolon.utils import PACKAGE_DIR, PROJECT_ROOT

WHO = {"authorized_by": "op", "reason": "test"}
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


async def _wait(session, scan_id):
    with anyio.fail_after(60):
        while (await _call(session, "scan_status", scan_id=scan_id))[
            "status"
        ] == "running":
            await anyio.sleep(0.1)
    return await _call(session, "scan_status", scan_id=scan_id)


@asynccontextmanager
async def _client(command, folder):
    env = {"PATH": os.environ["PATH"], "HOME": str(folder)}
    env["RESULTS_OUTPUT_PATH"] = str(folder)
    server = StdioServerParameters(command=command[0], args=command[1:], env=env)
    async with stdio_client(server) as pipes, ClientSession(*pipes) as session:
        started = await session.initialize()
        assert "get_plan" in started.instructions
        yield session


async def _start(folder):
    async with _client(SERVER, folder) as session:
        assert not (await session.call_tool("list_scans")).isError


async def _use(folder):
    async with _client(INVENTED, folder) as session:
        target = {"email": "test@example.com", "name": "John Smith", "state": "CA"}
        scan = await _call(session, "scan_target", target=target, **WHO)
        done = await _wait(session, scan["scan_id"])
        assert done["status"] == "done", done

        plan = await _call(session, "get_plan", scan_id=scan["scan_id"])
        leak = next(x for x in plan["leaks"] if x["status"] == "open")
        steps = await session.call_tool("get_steps", {"skill": leak["fix"]["skill"]})
        assert steps.content[0].text.startswith("# ")
        plan = await _call(
            session, "update_plan", scan_id=scan["scan_id"], done=[leak["id"]]
        )
        [after] = [x for x in plan["leaks"] if x["id"] == leak["id"]]
        assert after["status"] == "done"

        again = await _call(session, "verify_plan", scan_id=scan["scan_id"], **WHO)
        assert (await _wait(session, again["scan_id"]))["status"] == "done"
        plan = await _call(session, "get_plan", scan_id=again["scan_id"])
        assert leak["id"] in {x["id"] for x in plan["leaks"]}

        wrong = await session.call_tool("get_plan", {"scan_id": "nothing"})
        assert wrong.isError and "no scan" in wrong.content[0].text


def test_the_command_of_the_plugin_starts_the_server(tmp_path):
    anyio.run(_start, tmp_path)


def test_a_client_can_scan_plan_answer_and_verify(tmp_path):
    anyio.run(_use, tmp_path)
