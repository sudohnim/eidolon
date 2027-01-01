"""Run a scan and give its short result.

The CLI and the MCP server call these functions, and no other part of the scan.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Collection
from functools import wraps
from typing import Concatenate

from pydantic import BaseModel

from eidolon.core import people, repository
from eidolon.core.authorization import Authorization
from eidolon.core.leaks import progress
from eidolon.core.optout import numbers, seen_pages
from eidolon.core.pages import SeenPage, with_pages
from eidolon.core.request import ScanRequest
from eidolon.core.state import ScanState
from eidolon.core.streets import hider, resolve

logger = logging.getLogger(__name__)


class ScanResult(BaseModel):
    person: str
    identifier: str
    #: 5 of 12 leaks closed
    progress: str = ""
    #: how many pages on people-search sites are in each state
    pages: dict[str, int] = {}
    summary: str = ""
    top_risks: list[str] = []
    skipped_sources: list[str] = []
    failed_sources: list[str] = []
    #: the JSON file of the scan
    path: str = ""


def scan_person(person: str, authorization: Authorization | None = None) -> ScanState:
    """Scan a person with the details in their folder, and wait until the end. Only a
    scan proves which leaks of the last one are closed.

    A call from code can leave out the authorization: the audit log then says
    "unattested".
    """
    from eidolon.core.authorization import record_authorization
    from eidolon.pipeline.intake import intake
    from eidolon.pipeline.steps import run_steps

    auth = authorization or Authorization.unattested()
    if not auth.is_attested:
        logger.warning("scan without an authorization, recorded as 'unattested'")
    one = people.load(person)
    record_authorization(auth, person=person, target=one.label)
    return run_steps(intake(one, auth))


def run_scan(
    request: ScanRequest, authorization: Authorization | None = None
) -> ScanResult:
    return result_of(scan_person(people.remember(request).id, authorization))


def change[**P](
    step: Callable[Concatenate[ScanState, P], ScanState],
) -> Callable[Concatenate[ScanState, P], ScanState]:
    """A change starts from the newest copy on the disk, and no other program can
    change the person at the same time."""

    @wraps(step)
    def alone(state: ScanState, *args: P.args, **kwargs: P.kwargs) -> ScanState:
        with people.alone():
            return step(state_of(state.person), *args, **kwargs)

    return alone


@change
def decide(state: ScanState, mine: list[str], not_mine: list[str]) -> ScanState:
    """Apply the decisions of the user to the last scan, with no new search."""
    if ids := {x.id for x in state.leaks} & {*mine, *not_mine}:
        raise ValueError(f"{ids.pop()} is a leak: give its values, not its id")
    mine, not_mine = _meant(state, mine), _meant(state, not_mine)
    with people.edit(state.person) as person:
        person.add(people.Person(mine=mine, not_mine=not_mine))
    return _as_said(state, person)


def _meant(state: ScanState, said: list[str]) -> list[str]:
    """The values of the results, for the values without a street that a user saw."""
    values = [x for leak in state.leaks for x in leak.fix.inputs.get("values") or []]
    values += [page.page for page, _, _ in seen_pages(state) if "/" in page.page]
    hide = hider(state)
    shown = {hide(value): value for value in values}
    out = []
    for value in said:
        if not (found := [shown[value]] if value in shown else resolve(state, value)):
            raise ValueError("no result has this address")
        out += found
    return out


@change
def answer(state: ScanState, leak_ids: list[str], status: str) -> ScanState:
    """Record that the user did a change, does not want it, or opens it again."""
    if wrong := set(leak_ids) - {x.id for x in state.leaks}:
        raise ValueError(f"no leak {', '.join(sorted(wrong))} in this scan")
    for leak in state.leaks:
        if leak.id in leak_ids and leak.status in ("undecided", "closed"):
            raise ValueError(
                f"{leak.id} is {leak.status}. An undecided leak takes only mine or "
                "not_mine"
            )
    leaks = [x.answered(status) if x.id in leak_ids else x for x in state.leaks]
    said = [x for x in leaks if x.id in leak_ids]
    with people.edit(state.person) as person:
        person.add(people.Person(leaks=said))
    return replan(state.model_copy(update={"leaks": leaks}))


def _as_said(state: ScanState, person: people.Person) -> ScanState:
    """The state with the details and the answers that are in the folder now."""
    from eidolon.pipeline.intake import said
    from eidolon.pipeline.steps import judge_again

    now = said(person)
    # a scan of an older version has no list of leaks
    if state.leaks and all(getattr(state, x) == value for x, value in now.items()):
        return state
    return replan(judge_again(state.model_copy(update=now)))


def plan_of(person: str = "") -> ScanState:
    """The last scan of a person, with its list of leaks."""
    with people.alone():
        one = people.named(person)
        return _as_said(repository.load(one.id), one)


def state_of(person: str = "") -> ScanState:
    """The last scan of a person. Without a scan, what the user said and recorded."""
    from eidolon.pipeline.intake import intake
    from eidolon.pipeline.steps import judge_again, page_node

    with people.alone():
        one = people.named(person)
        if repository.scans(one.id):
            return _as_said(repository.load(one.id), one)
        start = intake(one).model_copy(update={"leaks": one.leaks})
        return replan(judge_again(page_node(start)))


@change
def add_pages(
    state: ScanState, pages: list[SeenPage], from_user: bool = False
) -> ScanState:
    """Record what these pages showed in the browser. Raises ValueError for a page of
    an unknown site, unless the user gave the link."""
    from eidolon.pipeline.steps import judge_again

    for page in pages:
        if not (page.site or from_user):
            raise ValueError(
                "this site is not in the list of people-search sites: ask the user "
                "for the link of the page"
            )
        if not (page.gone or page.name):
            raise ValueError("give the name on the page, or say that it is gone")
    with people.edit(state.person) as person:
        person.add(people.Person(pages=pages))
    state, looked = with_pages(state, pages)
    return replan(judge_again(state), looked)


def replan(state: ScanState, looked: Collection[str] = ()) -> ScanState:
    """Make the list again, and save it in the scan and in the file of the person.
    ``looked`` has the results that the user looked at now."""
    from eidolon.pipeline.closing import close

    state = close(state, state.paths, state.leaks, scanned=False, looked=looked)
    if repository.path_of(state).exists():
        repository.save(state)
    with people.edit(state.person) as person:
        person.leaks = state.leaks
    return state


def result_of(scan_state: ScanState) -> ScanResult:
    """The headline result of a finished scan."""

    analysis, hide = scan_state.analysis_result, hider(scan_state)
    return ScanResult(
        person=scan_state.person,
        identifier=_identifier(scan_state),
        progress=progress(scan_state.leaks),
        pages=numbers(people.requests_of(scan_state)),
        summary=hide(analysis.identity_summary),
        top_risks=hide(analysis.top_risks),
        skipped_sources=scan_state.skipped_sources(),
        failed_sources=scan_state.failed_sources(),
        path=str(repository.path_of(scan_state)),
    )


def _identifier(state: ScanState) -> str:
    primary = state.classifications[0] if state.classifications else None
    return primary.value if primary else "unknown"
