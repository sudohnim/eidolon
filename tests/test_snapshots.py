"""The full output of a scan and of the tools, word for word.

UPDATE_SNAPSHOTS=1 uv run pytest tests/test_snapshots.py writes the files again.
"""

import asyncio
import json
import os
import re
from datetime import date, datetime, timezone
from inspect import cleandoc
from pathlib import Path

import pytest

from eidolon.app import runner
from eidolon.core import repository
from eidolon.core.pages import SeenPage
from eidolon.core.request import ScanRequest
from eidolon.mcp import server
from eidolon.report import render

SNAPSHOTS = Path(__file__).parent / "snapshots"
PERSON = ScanRequest(
    email="testuser@example.com",
    username="testuser",
    phone="+14155552671",
    name="Test User",
    city="San Francisco",
    state="CA",
    hide=["address", "phone"],
)
NAME = ScanRequest(name="Test User", city="New York", state="NY")
PAGE = SeenPage(
    url="https://nuwber.com/person/1",
    name="Test User",
    age="41",
    addresses=["12 Oak St, San Francisco, CA"],
    phones=["+14155552671"],
    relatives=["Ann User"],
)


@pytest.fixture(autouse=True)
def same_marks(output_folder):
    (output_folder / "local.key").write_bytes(b"0" * 32)


def _same_each_day(text, ids):
    for number, scan_id in enumerate(ids, 1):
        text = text.replace(scan_id, f"<scan {number}>")
    text = re.sub(rf"{datetime.now(timezone.utc):%Y-%m-%d}T[\d:.]+Z?", "<now>", text)
    today = date.today()
    text = text.replace(f"{today:%B} {today.day}, {today.year}", "<today>")

    def relative(found):
        days = (date.fromisoformat(found[0]) - today).days
        return f"<today + {days}>" if -1 <= days <= 400 else found[0]

    return re.sub(r"\b20\d\d-[01]\d-[0-3]\d\b", relative, text)


def _check(name, value, *ids):
    text = value if isinstance(value, str) else json.dumps(value, indent=2)
    text = _same_each_day(text, ids).rstrip() + "\n"
    path = SNAPSHOTS / name
    if os.environ.get("UPDATE_SNAPSHOTS"):
        path.write_text(text)
    assert text == path.read_text()


@pytest.mark.parametrize("kind, request_", [("person", PERSON), ("name", NAME)])
def test_a_scan_gives_the_same_leaks_plan_and_report(kind, request_):
    scan_id = runner.scan_person(request_).run_id
    server.add_page(scan_id, PAGE)
    state = repository.load(scan_id)
    _check(f"{kind}_leaks.json", [x.model_dump(mode="json") for x in state.leaks])
    _check(f"{kind}_plan.json", server.get_plan(scan_id), scan_id)
    _check(f"{kind}_report.md", render(state, "md"), scan_id)


def test_a_second_scan_gives_the_same_changes():
    first = runner.scan_person(PERSON).run_id
    leaks = server.get_plan(first)["leaks"]
    of = {x["status"]: x for x in leaks}
    server.update_plan(first, done=[of["open"]["id"]])
    server.update_plan(first, not_mine=of["undecided"]["fix"]["inputs"]["values"])
    second = runner.scan_person(PERSON).run_id
    _check("second_plan.json", server.get_plan(second), first, second)
    _check("second_report.md", render(repository.load(second), "md"), first, second)


def test_each_tool_keeps_its_name_its_inputs_and_its_text():
    tools = asyncio.run(server.mcp.list_tools())
    keep = {"name", "description", "inputSchema", "annotations"}
    for tool in tools:
        # Python 3.13 removes the indentation of a docstring
        tool.description = cleandoc(tool.description)
    _check("tools.json", [t.model_dump(mode="json", include=keep) for t in tools])
    _check("instructions.md", server.mcp.instructions)
