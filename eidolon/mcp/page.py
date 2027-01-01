"""The one page for the user. The server and the terminal show the same."""

from __future__ import annotations

from eidolon.app import jobs, optouts
from eidolon.core import progress, repository
from eidolon.core.leaks import progress as leak_progress
from eidolon.core.state import ScanState
from eidolon.core.streets import hider
from eidolon.report.builders import unsearched
from eidolon.report.sanitize import sanitize_inline
from eidolon.utils import counted


def status(state: ScanState) -> str:
    """The scan and what it could not search, the leaks, and the sites."""
    parts = (_scan_of(state), _leaks_of(state), optouts.status(state))
    return "\n\n".join(filter(None, parts))


def _scan_of(state: ScanState) -> str:
    """What the scan does now. After it, which sources gave no answer."""
    job = jobs.JOBS.get(state.person, jobs.Job("done"))
    if job.status == "running":
        now = progress.get(state.person)
        left = ", ".join(now["sources_running"]) or "nothing"
        return f"The scan runs: {now['stage']}. It waits for {left}."
    if job.status == "waiting":
        return "The scan starts after other scans."
    if job.status == "error":
        return f"The scan failed: {job.error}."
    if not repository.scans(state.person):
        return "There is no scan yet."
    lines = [f"Last scan: {state.scanned_at.astimezone():%Y-%m-%d}."]
    if not state.leaks:
        lines.append("It found no leak.")
    if missed := unsearched(state):
        lines.append("There can be more leaks, because these gave no answer:")
    return "\n".join([*lines, *(f"- {sanitize_inline(x)}" for x in missed)])


def _leaks_of(state: ScanState) -> str:
    """The leaks that wait for the user, and how far the others are."""
    hide, done = hider(state), [x for x in state.leaks if x.status == "done"]
    said = [leak_progress(state.leaks)]
    if days := sorted(x.check_on for x in done if x.check_on):
        said.append(
            f"From {days[0]} on, a new scan can prove {counted(len(days), 'change')}"
        )
    rows = [
        " | ".join(sanitize_inline(y).replace("|", "/") for y in (x.leak, x.fix.title))
        + f" | {x.id}"
        for x in optouts.to_close(state)
    ]
    head = ["Leak | You do | Id", "--- | --- | ---"] * bool(rows)
    table = [f"| {x} |" for x in [*head, *rows]]
    return hide("\n".join([*(f"{x}." for x in said if x), "", *table])).strip()
