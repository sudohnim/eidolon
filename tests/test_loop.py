"""The requests of one person over the protocol: how much the model does and reads."""

import asyncio
import json
from datetime import date, timedelta

from mcp.shared.memory import create_connected_server_and_client_session as connect
from mcp.types import ElicitResult

from eidolon.app import runner
from eidolon.core import repository, subjects
from eidolon.core.request import ScanRequest
from eidolon.mcp import server
from eidolon.pipeline.look import site_links

AGE = 41
WHO = ScanRequest(
    name="Jane Quackenbush",
    city="Albany",
    state="NY",
    birth_year=date.today().year - AGE,
    middle_name="R",
)
SHOWN = {
    "name": "Jane R Quackenbush",
    "age": f"{AGE}",
    "addresses": ["12 Oak St, Albany, NY 12207", "9 Elm St, Troy, NY 12180"],
    "phones": ["(518) 555-0142"],
    "relatives": ["Ann Quackenbush", "Mark Quackenbush"],
    "seen_on": f"{date.today() - timedelta(days=9)}",
}


class Agent:
    """A program that does each step at once, and a user who says yes."""

    def __init__(self, scan_id):
        self.scan_id = scan_id
        self.calls: list[str] = []
        self.questions: list[str] = []
        self.size = 0

    async def _user(self, context, params):
        self.questions.append(params.message)
        return ElicitResult(action="accept", content={})

    def run(self, pages):
        """Do the loop until nothing is left. ``pages`` has what the searches show."""
        return asyncio.run(self._run(pages))

    async def _run(self, pages):
        client = connect(server.mcp._mcp_server, elicitation_callback=self._user)
        async with client as session:

            async def call(name, **given):
                given["scan_id"] = self.scan_id
                answer = await session.call_tool(name, given)
                text = answer.content[0].text
                assert not answer.isError, text
                self.calls.append(name)
                self.size += len(json.dumps(given)) + len(text)
                return json.loads(text)

            run = await call("next_step")
            while run["step"] != "wait":
                if run["step"] == "approve":
                    run = await call("approve")
                    continue
                results = [self._do(row, pages) for row in run["sites"]]
                run = await call("record", results=results)
                assert "errors" not in run
        return run

    def _do(self, row, pages):
        said = {"site": row["site"]}
        if row["step"] == "search":
            link = pages.get(row["site"])
            if not link:
                return said | {"status": "not found"}
            return said | {"status": "found", "pages": [{"url": link, **SHOWN}]}
        status = {"send": "sent", "confirm": "confirmed"}[row["step"]]
        return said | {"status": status, "page": row["page"]}


def test_twenty_pages_need_few_calls_and_little_text():
    scan_id = runner.run_scan(WHO).scan_id
    sites = list(site_links(repository.load(scan_id)))
    pages = {
        site: f"https://{site}/jane-quackenbush/albany-ny/1" for site in sites[:20]
    }
    agent = Agent(scan_id)
    agent.run(pages)
    assert server.get_plan(scan_id)["pages"] == {"sent": 20}
    # the waiting time of each site is over, and no page is there
    with subjects.edit(repository.load(scan_id)) as person:
        for page in person.optouts:
            page.check_on = date.today() if page.page else page.check_on
    last = agent.run({})
    assert server.get_plan(scan_id)["pages"] == {"gone": 20}
    assert last["next_search"] and len(agent.questions) == 2
    assert len(agent.calls) < 30 and agent.size < 100_000
