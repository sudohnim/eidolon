"""One list of leaks: what the results show.

Each scan makes the list again, so the next scan is the proof of a change.
"""

from __future__ import annotations

import logging
from collections.abc import Collection
from datetime import date
from typing import cast
from urllib.parse import urlsplit

from eidolon.core import people, repository
from eidolon.core.leaks import Leak, Seen, Status, in_order, next_status
from eidolon.core.monitoring import not_searched
from eidolon.core.pages import SOURCE
from eidolon.core.state import ScanState
from eidolon.pipeline.leaks import leaks_of
from eidolon.sources.registry import still

logger = logging.getLogger(__name__)


def _copied(state: ScanState, sources: list[str]) -> bool:
    """The result is a copy from an earlier scan."""
    return bool(sources) and set(sources) <= state.carried.keys()


def _merge(
    state: ScanState,
    now: list[Leak],
    before: list[Leak],
    scanned: bool,
    skipped: Collection[str],
    looked: Collection[str],
) -> list[Leak]:
    """The state of each leak, against the list ``before``."""
    old = {x.id: x for x in before}
    out = []
    for leak in now:
        was = old.pop(leak.id, None)
        seen: Seen = "shown"
        if leak.status == "undecided":
            seen = "unsure"
        elif _copied(state, leak.sources):
            seen = "copied"
        elif was and was.status == "done":
            # a new breach needs a new answer; a page must be gone at the check date
            looks = scanned or bool(set(leak.pages) & set(looked))
            late = looks and "" < was.check_on <= _last_seen(state, leak)
            grown = leak.fix.days is None and not set(leak.pages) <= set(was.pages)
            seen, leak.back = "again" if late or grown else "shown", late
        leak.status = cast(Status, next_status(was.status if was else "open", seen))
        if was and seen != "unsure":
            leak.back = leak.back or was.back or was.status == "closed"
        if was and leak.status == "done":
            leak.done_on, leak.check_on = was.done_on, was.check_on
        out.append(leak)
    for leak in old.values():
        gone = bool(leak.pages) and set(leak.pages) <= set(looked)
        seen = "gone" if gone else _missing(state, leak, now, scanned, skipped)
        if status := next_status(leak.status, seen):
            day = leak.closed_on if leak.status == "closed" else f"{date.today()}"
            update = {"status": status, "closed_on": day if status == "closed" else ""}
            out.append(leak.model_copy(update=update))
    return out


def _last_seen(state: ScanState, leak: Leak) -> str:
    """The day on which a source or the user saw the pages of the leak."""
    found = [f for f in cast(list, state.findings) if f.dedup_key in leak.pages]
    days = [f.provenance.retrieved_at for f in found if f.sources == [SOURCE]]
    if not days or len(days) < len(found):
        return date.today().isoformat()
    return max(f"{day.date()}" for day in days if day)


def _missing(
    state: ScanState,
    leak: Leak,
    now: list[Leak],
    scanned: bool,
    skipped: Collection[str],
) -> Seen:
    """Why the results do not show a leak now."""
    others = {f.dedup_key for f in cast(list, state.rejected)}
    if leak.pages and set(leak.pages) <= others:
        return "a stranger"
    if not scanned:
        return "not scanned"
    level = {f.dedup_key: f.confidence for f in cast(list, state.findings)}
    # without the proof of a failed source, a page can look like a stranger's
    doubt = any(level.get(p) == "unverified" for p in leak.pages)
    here = [
        x
        for x in now
        if x.fix.skill == leak.fix.skill or (x.status == "undecided" and not doubt)
    ]
    if any(set(leak.pages) <= set(x.pages) for x in here):
        return "covered"
    ran = {r.name for r in state.results.values()} - state.unfinished()
    unknown = (
        not set(leak.sources) <= ran
        or bool(set(leak.searched) & set(skipped))
        or (doubt and bool(state.failed_sources()))
    )
    return "unknown" if unknown else "gone"


def close(
    state: ScanState,
    leaks: list[Leak],
    scanned: bool = True,
    skipped: Collection[str] = (),
    looked: Collection[str] = (),
) -> ScanState:
    """Make the list again, and compare it with the ``leaks`` of the last one.
    ``skipped`` has the identifiers that this scan did not search, and ``looked``
    the results that the user looked at now."""
    # an older list has the pages that are now only in the list of the requests
    leaks = [
        x.model_copy(update={"sources": still(x.sources)})
        for x in leaks
        if x.fix.skill != "broker-optout" and (still(x.sources) or not x.sources)
    ]
    merged = _merge(state, leaks_of(state), leaks, scanned, skipped, looked)
    leaks = in_order(merged)
    logger.info("closing: %d leaks", len(leaks))
    return state.model_copy(update={"leaks": leaks})


def closing_node(state: ScanState) -> ScanState:
    try:
        last = repository.last_scan(state)
        before = people.load(state.person).leaks
        return close(state, before, skipped=not_searched(last, state))
    except Exception as exc:
        # the report must still come out
        logger.error("closing: no list - %s", type(exc).__name__)
        return state


def due(state: ScanState) -> bool:
    """A change is old enough for a scan to prove it."""
    today = date.today().isoformat()
    return any("" < x.check_on <= today for x in state.leaks if x.status == "done")


def safe_link(url: str) -> bool:
    return urlsplit(url).scheme in ("http", "https")
