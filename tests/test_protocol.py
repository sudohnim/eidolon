"""The MCP server as a program, over the real protocol."""

import json
import os
import sys

import anyio
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

WHO = {"authorized_by": "op", "reason": "test"}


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


async def _use(folder):
    server = StdioServerParameters(
        command=sys.executable,
        args=["-m", "eidolon.mcp"],
        env={
            "PATH": os.environ["PATH"],
            "HOME": str(folder),
            "TEST_MODE": "true",
            "RESULTS_OUTPUT_PATH": str(folder),
        },
    )
    async with stdio_client(server) as pipes, ClientSession(*pipes) as session:
        started = await session.initialize()
        assert "get_plan" in started.instructions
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


def test_a_client_can_scan_plan_answer_and_verify(tmp_path):
    anyio.run(_use, tmp_path)
