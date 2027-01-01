"""The opt-out loop: the next step for the pages on people-search sites.

The AI client, or the user, moves the browser. This module remembers and checks.
"""

from __future__ import annotations

from collections.abc import Collection
from datetime import date, datetime, timezone
from typing import Any, Literal

from eidolon.app.runner import add_page, answer, change
from eidolon.core import subjects
from eidolon.core.findings import BrokerExposure, BrokerRecord, Confidence
from eidolon.core.optout import Approval, OptOut, SiteStatus
from eidolon.core.pages import SOURCE, SeenPage
from eidolon.core.playbooks import Playbook, playbook_of, rank, version
from eidolon.core.request import decision_key
from eidolon.core.state import ScanState
from eidolon.core.streets import hider
from eidolon.pipeline.leaks.brokers import deletion_request, deletion_right
from eidolon.pipeline.look import site_links

#: the sites that one step gives
FEW = 5
#: the time of the user for one site, to do a check and to open a link
MINUTES = 3
#: a link that works this many minutes can wait for the user
LONG = 24 * 60
#: the steps in their order, and what to do for each site
STEPS = {
    "confirm": "Open the link in the email of the site, then record 'confirmed'",
    "send": "Do the steps of the playbook, then record 'sent'",
    "search": "Open the link. Record each page about the person with add_page, and "
    "then what the search gave: 'found' or 'not found'",
    "ask": "Ask the user which pages are theirs, then call update_plan with each value",
    "approve": "Show all sites, pages, fields and receivers as one batch, and ask for "
    "the OK of the user",
    "write": "The site refused. Show the reason, and offer a request by email",
    "wait": "Nothing is left to do now",
}
Step = Literal["confirm", "send", "search", "ask", "approve", "write", "wait"]


def _seen(state: ScanState) -> list[tuple[OptOut, BrokerRecord, bool]]:
    """The pages in the results of the scan, what each one shows, and if a person
    looked at it in a browser."""
    out = []
    for f in state.findings_of(BrokerExposure):
        if not (playbook := playbook_of(f.domain)):
            continue
        sure = f.confidence in (Confidence.PROBABLE, Confidence.CONFIRMED)
        for record in f.records or [BrokerRecord()]:
            page = OptOut(
                site=playbook.site,
                page=record.url or f.domain,
                status="found" if sure else "undecided",
                changed_at=f.provenance.retrieved_at or state.scanned_at,
            )
            out.append((page, record, f.sources == [SOURCE]))
    return out


def _now(was: OptOut | None, seen: OptOut, by_person: bool) -> OptOut:
    """The state of a page that the results show."""
    if was is None or was.status in ("undecided", "found"):
        return seen
    # a page of the browser has a day, and no time
    day = seen.changed_at.date()
    newer = day > _day(was) if by_person else seen.changed_at > was.changed_at
    if was.status == "gone":
        return was.to("back") if newer else was
    late = was.check_on and was.check_on <= day
    return was.to("back") if was.status in ("sent", "confirmed") and late else was


def _day(page: OptOut) -> date:
    return page.changed_at.astimezone().date()


def pages_of(state: ScanState, past: list[OptOut]) -> list[OptOut]:
    """The state of each page of the person, from the results and from the past."""
    known = {decision_key(x.page): x for x in past if x.page and playbook_of(x.site)}
    others = {decision_key(x) for x in state.not_mine}
    closed = {p for x in state.leaks if x.status == "closed" for p in x.pages}
    out = []
    for seen, _, by_person in _seen(state):
        out.append(_now(known.pop(decision_key(seen.page), None), seen, by_person))
    for key, was in known.items():
        if key in others or was.status in ("undecided", "found"):
            continue
        gone = {f"broker:{key}", f"broker:{was.site}"} & closed
        out.append(was.to("gone") if gone and was.status != "gone" else was)
    return out


def _searches(
    state: ScanState, pages: list[OptOut], past: list[OptOut]
) -> list[OptOut]:
    """The sites that need a search now."""
    searches = {x.site: x for x in past if not x.page}
    out = []
    for site in site_links(state):
        search = searches.get(site) or OptOut(site=site)
        here = [p for p in pages if p.site == site]
        gone = [p for p in here if p.status == "gone"]
        if search.status == "not searched":
            # a source of the scan can have found this site already
            due = len(gone) == len(here)
        elif search.status == "broken":
            due = _day(search) < date.today()
        else:
            # a site can show only one page of a person at a time
            due = _due(search) or any(p.changed_at > search.changed_at for p in gone)
        if due or any(p.status in ("sent", "confirmed") and _due(p) for p in here):
            out.append(search)
    return out


def _due(page: OptOut) -> bool:
    return bool(page.check_on and page.check_on <= date.today())


def _can_wait(playbook: Playbook) -> bool:
    """If the user can confirm the request later on."""
    if playbook.confirm_by == "email link":
        return (playbook.link_minutes or 0) >= LONG
    return playbook.confirm_by in ("", "page")


def _minutes_left(page: OptOut, playbook: Playbook) -> float:
    """How long the link in the email still works, or less than 0 if it is unknown."""
    gone = datetime.now(timezone.utc) - page.changed_at
    return (playbook.link_minutes or 0) - gone.total_seconds() / 60


def _first(todo: dict[str, list[OptOut]], books: dict[str, Playbook]) -> str:
    """The step that comes now. A link that works long does not stop the requests."""
    step = next((s for s in STEPS if todo[s]), "wait")
    calm = all(
        _can_wait(b) and _minutes_left(p, b) > LONG / 2
        for p in todo["confirm"]
        for b in [books[p.site]]
    )
    return "send" if step == "confirm" and calm and todo["send"] else step


def _step(page: OptOut, playbook: Playbook) -> Step:
    """What a page needs now."""
    old = _day(page) < date.today()
    works = not old or _minutes_left(page, playbook) > 0
    if page.status == "sent" and playbook.confirm_by and works:
        return "confirm"
    if page.status == "broken" and old:
        return "approve"
    steps: dict[str, Step] = {
        "approved": "send",
        "undecided": "ask",
        "found": "approve",
        "back": "approve",
        "refused": "write",
    }
    return steps.get(page.status, "wait")


def _group(step: str, pages: list[OptOut], books: dict[str, Playbook]) -> list[OptOut]:
    """The pages of one step. The sites that need the user come last: first those that
    the user can confirm later, then only as many as the user can do in one go."""
    if step == "approve":
        return pages
    if step == "confirm":
        pages = sorted(pages, key=lambda p: _minutes_left(p, books[p.site]))
    alone = [p for p in pages if books[p.site].level in ("auto", "confirm")]
    if step != "send" or alone:
        return (alone or pages)[:FEW]
    if later := [p for p in pages if _can_wait(books[p.site])]:
        return later[:FEW]
    limits = [m for p in pages[:FEW] if (m := books[p.site].link_minutes)]
    return pages[: max(1, min([FEW, *(m // MINUTES for m in limits)]))]


def _todo(state: ScanState, later: Collection[str]) -> dict[str, list[OptOut]]:
    """step -> its pages and searches, the worst sites first."""
    past = subjects.person_of(state).optouts
    pages = pages_of(state, past)
    every = [*_searches(state, pages, past), *pages]
    books = {p.site: b for p in every if (b := playbook_of(p.site))}
    todo: dict[str, list[OptOut]] = {step: [] for step in STEPS}
    for page in sorted(every, key=lambda x: rank(books[x.site])):
        what = _step(page, books[page.site]) if page.page else "search"
        if (page.page or page.site) not in later:
            todo[what].append(page)
    return todo


def due(state: ScanState) -> dict[str, list[str]]:
    """step -> the names of its sites, without the ones that wait."""
    todo = _todo(state, ())
    todo.pop("wait")
    return {s: _names(pages) for s, pages in todo.items() if pages}


def _names(pages: list[OptOut]) -> list[str]:
    books = [b for p in pages if (b := playbook_of(p.site))]
    return list(dict.fromkeys(b.name for b in books))


def results(state: ScanState) -> list[OptOut]:
    """What happened on each site: its searches and its pages."""
    past = subjects.person_of(state).optouts
    every = [*pages_of(state, past), *(x for x in past if not x.page)]
    return sorted(every, key=lambda x: (x.site, x.changed_at))


def next_search(state: ScanState) -> str:
    """The day of the next search, or "" if there is none."""
    days = [x.check_on for x in results(state) if x.check_on]
    return f"{min(days, default='')}"


def next_step(state: ScanState, later: Collection[str] = ()) -> dict[str, Any]:
    """The step that comes next, its sites, and how much is left. ``later`` has the
    pages, and the sites to search, that the user does not want to do now."""
    todo = _todo(state, later)
    shown = {decision_key(p.page): record for p, record, _ in _seen(state)}
    links, place = site_links(state), state.location_state or ""
    every = [page for pages in todo.values() for page in pages]
    books = {p.site: b for p in every if (b := playbook_of(p.site))}
    step = _first(todo, books)
    return {
        "step": step,
        "do": STEPS[step],
        "sites": [
            _row(
                p,
                books[p.site],
                links.get(p.site),
                shown.get(decision_key(p.page)),
                place,
            )
            for p in _group(step, todo[step], books)
        ],
        "left": {s: len(todo[s]) for s in STEPS if s != "wait" and todo[s]},
        "came_back": _names([p for p in every if p.status == "back"]),
        "next_search": next_search(state),
    }


def _row(
    page: OptOut,
    playbook: Playbook,
    link: str | None,
    record: BrokerRecord | None,
    place: str,
) -> dict[str, Any]:
    row: dict[str, Any] = {
        "site": page.site,
        "name": playbook.name,
        "level": playbook.level,
        "status": page.status,
        "page": page.page,
        "check_on": f"{page.check_on or ''}",
        "reason": page.reason,
    }
    if not page.page:
        return row | {"search": link}
    if page.status == "undecided":
        address = next(iter(record.addresses), "") if record else ""
        link = page.page if "/" in page.page else ""
        row["value"] = link or address or f"https://{page.page}"
    if page.status == "refused" or playbook.way == "email":
        row["law"] = deletion_right(place)
        row["request"] = deletion_request(place, playbook.write_to)
    if record:
        row["shows"] = record.model_dump(exclude={"url"})
    return row | {
        "form": playbook.optout,
        "needs": playbook.needs,
        "domains": playbook.domains,
        "confirm_by": playbook.confirm_by,
        "link_minutes": playbook.link_minutes,
        "can_wait": _can_wait(playbook),
    }


@change
def record(
    state: ScanState, site: str, status: SiteStatus, page: str = "", reason: str = ""
) -> ScanState:
    """Keep what happened on a site. Without a ``page`` it is about the search."""
    if not (playbook := playbook_of(site)):
        raise ValueError(f"there is no playbook for {site!r}")
    if status in ("undecided", "approved", "back", "not searched"):
        raise ValueError(f"{status!r} comes from the user or from a search")
    past = subjects.person_of(state).optouts
    here = [p for p in pages_of(state, past) if p.site == playbook.site]
    if page:
        was = _page(state, here, page)
        new = was.to(status, playbook.days, reason=reason)
        if status == "sent" and was.playbook != version(playbook.site):
            raise ValueError(
                f"the playbook of {playbook.site} changed after the approval: ask again"
            )
        return _save(state, [new], [new] if status == "gone" else [])
    if status == "found" and not here:
        raise ValueError("call add_page for each page about the person first")
    # the search is the proof for each page of this site
    gone = [p.to("gone") for p in here if p.status != "gone"]
    before = [p for p in here if p.status == "gone"]
    search = next((x for x in past if x.key == (playbook.site, "")), None)
    new = (search or OptOut(site=playbook.site)).to(status, reason=reason)
    if status != "not found":
        return _save(state, [new], [])
    return _save(state, [*before, *gone, new], gone)


@change
def approve(state: ScanState, batch: list[Approval]) -> ScanState:
    """Keep what the user approved: all of the batch, or nothing."""
    pages = pages_of(state, subjects.person_of(state).optouts)
    return _save(state, [_approved(_page(state, pages, x.page), x) for x in batch], [])


def _approved(page: OptOut, said: Approval) -> OptOut:
    playbook = playbook_of(page.site)
    if not playbook or playbook.level == "broken":
        raise ValueError(f"the playbook of {page.site} does not work now")
    # a playbook that nobody tried yet does not know the fields
    if more := set(said.fields) - set(playbook.needs or said.fields):
        raise ValueError(f"{page.site} does not need: {', '.join(sorted(more))}")
    if wrong := set(said.receivers) - set(playbook.domains):
        raise ValueError(
            f"the playbook of {page.site} does not name {', '.join(sorted(wrong))}"
        )
    return page.to(
        "approved",
        playbook=version(page.site),
        fields=said.fields,
        receivers=said.receivers,
    )


def _page(state: ScanState, pages: list[OptOut], page: str) -> OptOut:
    key, hide = decision_key(page), hider(state)
    if found := next((p for p in pages if decision_key(p.page) == key), None):
        return found
    # the link of a page can have a street, and then the user saw only its site
    if len(same := [p for p in pages if decision_key(hide(p.page)) == key]) == 1:
        return same[0]
    raise ValueError(f"{page} is not in this run: record it with add_page first")


def _save(state: ScanState, new: list[OptOut], gone: list[OptOut]) -> ScanState:
    """Save the pages, and bring the list of leaks to the same state."""
    with subjects.edit(state) as subject:
        subject.add(subjects.Subject(optouts=new))
    for one in gone:
        if "/" in one.page:
            state = add_page(state, SeenPage(url=one.page, gone=True), False)
    pages = pages_of(state, subjects.person_of(state).optouts)
    sites = {x.site for x in new}
    finished = {s: all(_is_done(p) for p in pages if p.site == s) for s in sites}
    ids = [
        x.id
        for x in state.leaks
        if x.status == "open" and finished.get(str(x.fix.inputs.get("playbook")))
    ]
    return answer(state, ids, "done") if ids else state


def _is_done(page: OptOut) -> bool:
    """The user did all that the site asks for."""
    if page.status == "sent" and (playbook := playbook_of(page.site)):
        return playbook.confirm_by in ("", "page")
    return page.status in ("confirmed", "gone")
