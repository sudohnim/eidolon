"""The requests of one person over the protocol: how much the model does and reads."""

import asyncio
import json
from datetime import date, timedelta

from mcp.shared.memory import create_connected_server_and_client_session as connect
from mcp.types import ElicitResult

from eidolon.app import runner
from eidolon.core import people
from eidolon.core.optout import numbers
from eidolon.core.playbooks import playbook_of
from eidolon.mcp import server
from eidolon.pipeline.look import site_links
from tests.invented import JANE, tell, typed

SHOWN = {
    "name": "Jane R Quackenbush",
    "age": JANE.age,
    "addresses": ["12 Oak St, Albany, NY 12207", "9 Elm St, Troy, NY 12180"],
    "phones": ["(518) 555-0142"],
    "relatives": ["Ann Quackenbush", "Mark Quackenbush"],
    "seen_on": f"{date.today() - timedelta(days=9)}",
}


class Agent:
    """A program that does each step at once, and a user who gives their details one
    time and says yes."""

    def __init__(self):
        self.calls: list[str] = []
        self.questions: list[str] = []
        #: the sites with a check for a person
        self.checks: set[str] = set()
        self.size = 0

    async def _user(self, context, params):
        self.questions.append(params.message)
        fields = params.requestedSchema["properties"]
        said = {name: text for name, text in typed().items() if name in fields}
        return ElicitResult(action="accept", content=said)

    def run(self, pages, **start):
        """Do the loop until nothing is left. ``pages`` has what the searches show."""
        return asyncio.run(self._run(pages, **start))

    async def _run(self, pages, **start):
        client = connect(server.mcp._mcp_server, elicitation_callback=self._user)
        async with client as session:

            async def call(name, **given):
                answer = await session.call_tool(name, given)
                text = answer.content[0].text
                assert not answer.isError, text
                self.calls.append(name)
                self.size += len(json.dumps(given)) + len(text)
                return json.loads(text)

            if start:
                said = await call("start", **start)
                assert {"email", "address"} < {*said["user_gave"]}
            run = await call("next_step")
            while run["step"] not in ("list", "wait"):
                if run["step"] == "approve":
                    run = await call("approve")
                    continue
                results = [self._do(row, pages) for row in run["sites"]]
                run = await call("record", sites=results)
                assert "errors" not in run
        return run

    def _do(self, row, pages):
        said = {"site": row["site"]}
        if row["step"] == "search":
            link = pages.get(row["site"])
            if not link:
                return said | {"status": "not found"}
            return said | {"status": "found", "pages": [{"url": link, **SHOWN}]}
        if row["site"] in self.checks:
            more = {"page": row["page"], "reason": "I am not a robot"}
            return said | {"status": "needs user", **more}
        status = {"send": "sent", "confirm": "confirmed"}[row["step"]]
        return said | {"status": status, "page": row["page"]}


def counted():
    return numbers(people.requests_of(runner.state_of()))


def _pages():
    """One page on each of 20 sites that the agent can search."""
    known = tell().id
    links = site_links(runner.state_of(known))
    # a search without the name in its link is on the list of the user
    sites = [x for x in links if "{" in playbook_of(x).search]
    people.delete(known)
    return {site: f"https://{site}/jane-quackenbush/albany-ny/1" for site in sites[:20]}


def test_a_site_with_a_check_does_not_stop_the_others():
    pages, agent = _pages(), Agent()
    agent.checks = {*list(pages)[::4]}
    last = agent.run(pages, person="Jane Quackenbush, Albany, NY")
    # the details and the OK are the only two answers of the user
    assert len(agent.questions) == 2
    assert counted()["sent"] == 15
    assert last["step"] == "list"
    waits = [x for x in people.requests_of(runner.state_of()) if x.page and x.by_user]
    assert {x.site for x in waits} == agent.checks and len(waits) == 5


def test_twenty_pages_need_few_calls_and_little_text():
    pages = _pages()
    agent = Agent()
    agent.run(pages, person="Jane Quackenbush, Albany, NY")
    assert counted() == {"sent": 20}
    # the waiting time of each site is over, and no page is there
    with people.edit(people.named().id) as one:
        for page in one.optouts:
            page.check_on = date.today() if page.page else page.check_on
    last = agent.run({})
    assert counted() == {"gone": 20}
    # the details, the OK, and the pages that are gone
    assert last["next_search"] and len(agent.questions) == 3
    assert len(agent.calls) < 30 and agent.size < 105_000
