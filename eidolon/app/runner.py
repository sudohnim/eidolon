"""Run a scan and give its short result.

The CLI and the MCP server call these functions, and no other part of the scan.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Callable, Collection
from functools import wraps
from typing import Concatenate

from pydantic import BaseModel

from eidolon.core import repository, subjects
from eidolon.core.authorization import Authorization
from eidolon.core.leaks import progress
from eidolon.core.optout import numbers, seen_pages
from eidolon.core.pages import SeenPage, with_pages
from eidolon.core.request import ScanRequest
from eidolon.core.state import ScanState
from eidolon.core.streets import hider, resolve

logger = logging.getLogger(__name__)


class ScanResult(BaseModel):
    scan_id: str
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


def scan_person(
    request: ScanRequest,
    authorization: Authorization | None = None,
    run_id: str | None = None,
) -> ScanState:
    """Scan a person, and wait until the scan is finished.

    A call from code can leave out the authorization: the audit log then says
    "unattested".
    """
    from eidolon.core.authorization import record_authorization
    from eidolon.pipeline.intake import intake
    from eidolon.pipeline.steps import run_steps

    auth = authorization or Authorization.unattested()
    if not auth.is_attested:
        logger.warning("scan without an authorization, recorded as 'unattested'")
    run_id = run_id or uuid.uuid4().hex[:8]
    record_authorization(auth, scan_id=run_id, target=request.label)
    return run_steps(intake(request, run_id, auth))


def run_scan(
    request: ScanRequest,
    authorization: Authorization | None = None,
    run_id: str | None = None,
) -> ScanResult:
    return result_of(scan_person(request, authorization, run_id))


def verify_scan(
    scan_id: str, authorization: Authorization, run_id: str | None = None
) -> ScanResult:
    """Scan the same person again, to prove which leaks are closed."""
    state = plan_of(scan_id)
    return run_scan(ScanRequest.of(state), authorization, run_id)


def change[**P](
    step: Callable[Concatenate[ScanState, P], ScanState],
) -> Callable[Concatenate[ScanState, P], ScanState]:
    """A change starts from the newest copy on the disk, and no other program can
    change the scan at the same time."""

    @wraps(step)
    def alone(state: ScanState, *args: P.args, **kwargs: P.kwargs) -> ScanState:
        with subjects.alone():
            return step(repository.load(state.run_id), *args, **kwargs)

    return alone


@change
def decide(state: ScanState, mine: list[str], not_mine: list[str]) -> ScanState:
    """Apply the decisions of the user to a finished scan, with no new search."""
    from eidolon.pipeline.steps import judge_again

    if ids := {x.id for x in state.leaks} & {*mine, *not_mine}:
        raise ValueError(f"{ids.pop()} is a leak: give its values, not its id")
    mine, not_mine = _meant(state, mine), _meant(state, not_mine)
    with subjects.edit(state) as subject:
        subject.add(subjects.Subject(mine=mine, not_mine=not_mine))
    said = {"mine": subject.mine, "not_mine": subject.not_mine}
    return replan(judge_again(state.model_copy(update=said)))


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
    with subjects.edit(state) as subject:
        subject.add(subjects.Subject(leaks=said))
    return replan(state.model_copy(update={"leaks": leaks}))


def plan_of(scan_id: str) -> ScanState:
    """A finished personal scan with its list of leaks."""
    with subjects.alone():
        state = repository.load(scan_id)
        # a scan of an older version has no list
        return state if state.leaks else replan(state)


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
    with subjects.edit(state) as subject:
        subject.add(subjects.Subject(pages=pages))
    state, looked = with_pages(state, pages)
    return replan(judge_again(state), looked)


def replan(state: ScanState, looked: Collection[str] = ()) -> ScanState:
    """Make the list again, and save it. ``looked`` has the results that the user
    looked at now."""
    from eidolon.pipeline.closing import close

    state = close(state, state.paths, state.leaks, scanned=False, looked=looked)
    repository.save(state)
    with subjects.edit(state) as subject:
        if state.run_id == max(
            subject.scans, key=lambda x: subject.scans[x], default=""
        ):
            subject.leaks = state.leaks
    return state


def result_of(scan_state: ScanState) -> ScanResult:
    """The headline result of a finished scan."""

    analysis, hide = scan_state.analysis_result, hider(scan_state)
    return ScanResult(
        scan_id=scan_state.run_id,
        identifier=_identifier(scan_state),
        progress=progress(scan_state.leaks),
        pages=numbers(subjects.requests_of(scan_state)),
        summary=hide(analysis.identity_summary),
        top_risks=hide(analysis.top_risks),
        skipped_sources=scan_state.skipped_sources(),
        failed_sources=scan_state.failed_sources(),
        path=str(repository.scan_path(scan_state.run_id) or ""),
    )


def _identifier(state: ScanState) -> str:
    primary = state.classifications[0] if state.classifications else None
    return primary.value if primary else "unknown"
