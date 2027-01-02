"""The loop: the next step for the pages on people-search sites, and last the leaks.

The AI client, or the user, moves the browser. This module remembers and checks.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Collection, Mapping
from datetime import date, datetime, timedelta, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field

from eidolon import config
from eidolon.app import letters
from eidolon.app.runner import add_pages, change, decide
from eidolon.core import fields, people
from eidolon.core.details import Details, field_of
from eidolon.core.findings import BrokerExposure, BrokerRecord, Finding
from eidolon.core.leaks import Leak
from eidolon.core.optout import OptOut, Result, numbers, pages_of, seen_pages
from eidolon.core.pages import SeenPage
from eidolon.core.places import state_code
from eidolon.core.playbooks import (
    LONG,
    Playbook,
    playbook_of,
    rank,
    steps_for,
    version,
)
from eidolon.core.request import decision_key
from eidolon.core.state import ScanState
from eidolon.core.streets import hider, home
from eidolon.pipeline.decisions import decision_value
from eidolon.pipeline.leaks.brokers import DROP, deletion_request, deletion_right
from eidolon.pipeline.leaks.common import some
from eidolon.pipeline.look import site_links
from eidolon.utils import counted

#: the sites that one step gives
FEW = 5
#: the longest list of results in one question
MOST = 20
#: the time of the user for one site, to do a check and to open a link
MINUTES = 3
#: the steps in their order: what needs the user never stops the rest
STEPS = {
    "confirm": "Open the link, or type the code, in the email of each site, then "
    "record 'confirmed'. If you cannot read the mailbox, record 'needs user'",
    "send": "Do the steps in playbooks for each page, with only the values that it "
    "needs, then record 'sent'. If you cannot finish one alone, such as at a check "
    "for a person, record 'needs user', and go on",
    "search": "Open each link, then record 'found' with each page that can be about "
    "the person, or 'not found'. If the site refuses you, or shows a check for a "
    "person, record 'needs user'",
    "approve": "Call approve. eidolon itself asks the user, one time for all pages: "
    "which requests it can send, which pages are theirs, and which are gone",
    "letters": "Send one email to the write_to of each site, with the tool of the "
    "user for their mailbox: the letter, and nothing else. Then record 'sent', or "
    "'refused' if the address does not work. Without such a tool, record 'needs user' "
    "for one site",
    "list": "Only the user can do these, now or later. Show what each one needs, do "
    "the step of each site together, then call record. For a leak, get_steps has the "
    "proof and the steps. For an undecided one, call approve",
    "wait": "Nothing is left to do now",
}
Step = Literal["confirm", "send", "search", "approve", "letters", "list", "wait"]
#: how long the user has for a page, if no time is known
SOON, ANY_TIME = "soon: nobody knows the limit", "any time"
#: what the user says about a page in the one question of the step approve
ASKED = ("ask", "gone", "approve", "add")
#: what the user does for a page, the shortest time first
BY_USER = {
    "confirm": "Open the link, or give the code, that the site sent",
    "send": "Do the check, the call or the login of the form",
    "ask": "Say if this is the right person",
    "check": "Correct the details that the site does not know",
    "add": "Give the details that the site needs",
    "write": "Send the request by email, because the site refused",
    "search": "Open the search of the site, and look for the person",
    "approve": "Give the OK for the request",
    "gone": "Say if the page is gone",
}
#: the facts of a playbook that the steps with a page need
FACTS = {
    *("domains", "person_check", "confirmation", "confirm_by", "mail_from"),
    *("link_minutes", "write_to"),
}


class NothingWaits(ValueError):
    """No page and no leak needs an answer of the user."""


class SiteResult(BaseModel):
    """What happened on one site."""

    site: str = Field(description="Its domain, such as spokeo.com")
    status: Result
    pages: list[SeenPage] = Field(
        default=[],
        description="With 'found': each page of the search that can be about the "
        "person, also a page from before. Or a page of another site, if the USER gave "
        "you its link",
    )
    page: str = Field(
        default="", description="The link of the page, if it is about its request"
    )
    reason: str = Field(default="", description="What the site said")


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
            due = search.day < date.today()
        else:
            # a site can show only one page of a person at a time
            due = _due(search) or any(p.changed_at > search.changed_at for p in gone)
        late = [p for p in here if p.status in ("sent", "confirmed") and _due(p)]
        if due or any(not p.missing for p in late):
            out.append(search)
    return out


def _due(page: OptOut) -> bool:
    return bool(page.check_on and page.check_on <= date.today())


def _minutes_left(page: OptOut, playbook: Playbook) -> float:
    """How long the link in the email still works, or less than 0 if it is unknown."""
    gone = datetime.now(timezone.utc) - page.changed_at
    return (playbook.link_minutes or 0) - gone.total_seconds() / 60


def _first(todo: dict[str, list[OptOut]], books: dict[str, Playbook]) -> str:
    """The step that comes now. A link that works long does not stop the requests."""
    if config.is_unattended() and todo["search"]:
        return "search"
    step = next((s for s in STEPS if todo[s]), "wait")
    calm = all(
        b.can_wait and _minutes_left(p, b) > LONG / 2
        for p in todo["confirm"]
        for b in [books[p.site]]
    )
    return "send" if step == "confirm" and calm and todo["send"] else step


def _need(page: OptOut, playbook: Playbook) -> str:
    """What a page, or the search on a site, needs now."""
    if not page.page:
        return "search"
    if page.missing:
        return "gone"
    if playbook.broken:
        return "wait"
    old = page.day < date.today()
    works = not old or _minutes_left(page, playbook) > 0
    if page.status == "sent" and playbook.confirm_by not in ("", "page") and works:
        return "confirm"
    if page.status == "broken" and old:
        return "add" if page.lacks else "approve"
    if page.no_record:
        return "check"
    needs = {
        "approved": "send",
        "undecided": "ask",
        "found": "approve",
        "back": "approve",
        "refused": "write",
    }
    need = needs.get(page.status, "wait")
    return "add" if page.lacks and need in ("approve", "send") else need


def _step(page: OptOut, playbook: Playbook, reads_mail: bool) -> str:
    """The step that does it. What only the user can do is on their list."""
    need = _need(page, playbook)
    known = {
        "confirm": playbook.confirm_by != "email link"
        and not (reads_mail and playbook.confirm_by == "email code"),
        "send": not playbook.can_send(reads_mail),
        "search": not _can_search(playbook),
        "check": True,
        "write": True,
    }
    if known.get(need) or (page.by_user and need not in ("gone", "wait")):
        return "list"
    return "approve" if need in ASKED else need


def _can_search(playbook: Playbook) -> bool:
    """If the agent can search: with a link, or with a name and a place."""
    if "{" in playbook.search:
        return True
    form = playbook.search == playbook.optout or playbook.search_needs
    return not form and not config.is_unattended()


def _group(step: str, pages: list[OptOut], books: dict[str, Playbook]) -> list[OptOut]:
    """The pages that one step gives: for the user one type of work, and only as much
    as they can do in one go."""
    if step == "approve":
        return sorted(pages, key=lambda p: ASKED.index(_need(p, books[p.site])))
    if step == "list":
        needs = {p.key: _need(p, books[p.site]) for p in pages}
        step = next(x for x in BY_USER if x in needs.values())
        pages = [p for p in pages if needs[p.key] == step]
        if step == "send":
            return _in_one_go(pages, books)
    if step == "confirm":
        pages = sorted(pages, key=lambda p: _minutes_left(p, books[p.site]))
    return pages[:FEW]


def _in_one_go(pages: list[OptOut], books: dict[str, Playbook]) -> list[OptOut]:
    """First the forms that the user can confirm later. Of the others, only as many as
    the user can confirm in time."""
    if later := [p for p in pages if books[p.site].can_wait]:
        return later[:FEW]
    limits = [m for p in pages[:FEW] if (m := books[p.site].link_minutes)]
    return pages[: max(1, min([FEW, *(m // MINUTES for m in limits)]))]


def _todo(state: ScanState) -> dict[str, list[OptOut]]:
    """step -> its pages and searches, the worst sites first."""
    one, pages = people.load(state.person), people.requests_of(state)
    past, reads_mail = one.optouts, one.details.reads_mail == "Yes"
    every = [*_searches(state, pages, past), *pages]
    books = {p.site: b for p in every if (b := playbook_of(p.site))}
    todo: dict[str, list[OptOut]] = {step: [] for step in STEPS}
    for page in sorted(every, key=lambda x: rank(books[x.site])):
        todo[_step(page, books[page.site], reads_mail)].append(page)
    return todo


def _names(pages: list[OptOut]) -> list[str]:
    books = [b for p in pages if (b := playbook_of(p.site))]
    return list(dict.fromkeys(b.name for b in books))


def status(state: ScanState) -> str:
    """What waits for the user, the shortest time first."""
    todo = _todo(state)
    waits: dict[tuple[str, str, str], list[str]] = {}
    for page in [*todo["approve"], *todo["list"]]:
        if book := playbook_of(page.site):
            row = (_until(page, book), page.shown, BY_USER[_need(page, book)])
            waits.setdefault(row, []).append(book.name)
    lines = ["| Sites | State | You do | Until |", "|---|---|---|---|"]
    for row in sorted(waits, key=lambda x: (x[0] == ANY_TIME, x[0] != SOON, x[0])):
        until, shown, do = row
        names = ", ".join(dict.fromkeys(waits[row]))
        lines.append(f"| {names} | {shown} | {do} | {until} |")
    head = lines if waits else ["No site waits for you."]
    return "\n".join([*head, "", *counts(state)])


def counts(state: ScanState) -> list[str]:
    """How far the run is."""
    todo, pages = _todo(state), people.requests_of(state)
    words = {"confirm": ("email",), "send": ("form",), "search": ("search", "searches")}
    left = [counted(len(todo[x]), *word) for x, word in words.items() if todo[x]]
    shown = [f"{n} {word}" for word, n in numbers(pages).items()]
    here = {p.site for p in pages}
    empty = {x.site for x in results(state) if x.shown == "no page"} - here
    facts = {
        "Left to do": ", ".join(left) or "nothing",
        "Pages": ", ".join(shown) or "none",
        "No page": counted(len(empty), "site") * bool(empty),
        "Came back": ", ".join(_names([p for p in pages if p.status == "back"])),
        "Emails to companies": letters.progress(people.load(state.person)),
        "Next search": next_search(state),
    }
    # a state can end with a "?"
    ends = {name: text + "." * (text[-1:] != "?") for name, text in facts.items()}
    return [f"{name}: {ends[name]}" for name, text in facts.items() if text]


def _until(page: OptOut, playbook: Playbook) -> str:
    """How long the user has for a page."""
    if _need(page, playbook) != "confirm":
        return ANY_TIME
    if not playbook.link_minutes:
        return SOON
    end = page.changed_at + timedelta(minutes=playbook.link_minutes)
    return f"{end.astimezone():%Y-%m-%d %H:%M}"


def results(state: ScanState) -> list[OptOut]:
    """What happened on each site: its pages, and each search without a page."""
    past = people.load(state.person).optouts
    searches = [x for x in past if not x.page and x.status != "found"]
    every = [*people.requests_of(state), *searches]
    return sorted(every, key=lambda x: (x.site, x.changed_at))


def next_search(state: ScanState) -> str:
    """The day of the next search, or "" if there is none."""
    days = [x.check_on for x in results(state) if x.check_on]
    return f"{min(days, default='')}"


def next_step(state: ScanState) -> dict[str, Any]:
    """The step that comes next, its sites, and how much is left."""
    todo = _todo(state)
    every = [page for pages in todo.values() for page in pages]
    books = {p.site: b for p in every if (b := playbook_of(p.site))}
    step, leaks = _first(todo, books), to_close(state)
    if step == "wait" and leaks:
        step = "list"
    one = people.load(state.person)
    mail = [] if config.is_unattended() else letters.due(one)
    if step in ("list", "wait"):
        step = "approve" if letters.question(one) else "letters" if mail else step
    mail = mail if step == "letters" else []
    group = _group(step, todo[step], books) if step != "wait" and todo[step] else []
    texts = [
        steps_for(books[p.site])
        for p in group
        if _need(p, books[p.site]) in ("send", "confirm")
    ]
    return {
        "step": step,
        "do": STEPS[step],
        "sites": _rows(state, group)
        or [{"site": x["domain"], "write_to": x["email"]} for x in mail],
        "letter": letters.letter(one) if mail else "",
        "leaks": [
            {"id": x.id, "leak": x.leak, "status": x.status, "fix": x.fix.title}
            for x in leaks[: FEW * (step == "list")]
        ],
        "playbooks": {site: text for x in texts for site, text in x.items()},
        "values": _values(state, group, books),
        "left": {s: len(todo[s]) for s in STEPS if s != "wait" and todo[s]}
        | ({"leaks": len(leaks)} if leaks else {}),
        "drop": DROP * (state_code(state.location_state or "") == "ca"),
        "next_search": next_search(state),
    }


def to_close(state: ScanState) -> list[Leak]:
    """The leaks that wait for the user, the worst ones first."""
    return [x for x in state.leaks if x.status in ("open", "undecided")]


def _values(
    state: ScanState, pages: list[OptOut], books: dict[str, Playbook]
) -> list[str]:
    """The names that the agent types. eidolon-browser has the values."""
    one = people.load(state.person)
    needs: list[str] = []
    for page in pages:
        playbook = books[page.site]
        if (need := _need(page, playbook)) == "send":
            needs += [*playbook.needs, *one.helper]
        typed = need == "search" and "{" not in playbook.search
        if typed and _can_search(playbook):
            needs += ["name", "city", "state"]
    return fields.names(one, needs)


def to_answer(state: ScanState) -> list[dict[str, Any]]:
    """What is in the one question of the user: the new pages, or if there are none,
    those on their list that only an answer moves on. Then a few undecided leaks."""
    todo = _todo(state)
    rows = _rows(state, todo["approve"] or todo["list"])
    asked = [x for x in rows if x["step"] in (*ASKED, "check")]
    unsure = [x for x in state.leaks if x.status == "undecided" and values_of(x)]
    asked += [
        {
            "step": "leak",
            "page": x.id,
            "name": x.leak,
            "links": [p.url for p in x.proof],
            "values": values_of(x)[:MOST],
        }
        for x in unsure[:FEW]
    ]
    asked += letters.question(people.load(state.person))
    if not asked:
        raise NothingWaits("nothing waits for an answer of the user")
    return asked


def values_of(leak: Leak) -> list[str]:
    """The results of an undecided leak, each one with its link or its address."""
    return [*leak.fix.inputs.get("values", [])]


def answers(state: ScanState) -> dict[str, bool]:
    """Each page and each result of a leak that has an answer, or that needs none
    -> if it is about the person."""
    one, ready = people.load(state.person), ("found", "approved", "back")
    clear = [p.page for p in people.requests_of(state) if p.status in ready]
    sure = {page for x in state.leaks if x.status != "undecided" for page in x.pages}
    clear += [
        decision_value(f)
        for f in state.findings_of(Finding)
        if f.dedup_key in sure and not isinstance(f, BrokerExposure)
    ]
    said = dict.fromkeys(filter(None, [*clear, *one.mine]), True)
    return said | dict.fromkeys(one.not_mine, False)


def to_correct(state: ScanState, rows: list[dict[str, Any]]) -> dict[str, str]:
    """The details that the user has to look at before they answer, and the reason."""
    yours = [
        x["shows"] for x in rows if x["step"] in ("approve", "add") and "shows" in x
    ]
    out = _doubts(people.load(state.person).details, yours)
    for step, text in {"add": "Needed by", "check": "Nobody found with it by"}.items():
        sites: dict[str, dict[str, None]] = {}
        for row in rows:
            for need in row["correct"] if row["step"] == step else []:
                sites.setdefault(field_of(need), {})[row["name"]] = None
        for field, names in sites.items():
            said = f"{text} {some(names, 3)}."
            out[field] = f"{out[field]} {said}" if field in out else said
    return out


def _doubts(details: Details, pages: list[dict[str, Any]]) -> dict[str, str]:
    """Where a detail does not agree with the pages of the person. It shows no street,
    and no number of it."""
    out = {}
    ages = Counter(a[0] for x in pages if (a := re.match(r"\d+", x["age"])))
    for age, count in ages.most_common(1):
        if details.age and count > ages[details.age]:
            shows = counted(count, "page shows", "pages show")
            out["birth_date"] = f"{shows} the age {age}, and this gives {details.age}."
    here = home(f"{details.address}, {details.zip or details.city}")
    homes = [x for page in pages for a in page["addresses"] if (x := home(a))]
    street = [x for x in homes if here and x[1] == here[1]]
    same = [zip_code for number, _, zip_code in street if here and number == here[0]]
    if street and not same:
        out["address"] = "The pages show another house number for this street."
    if same and details.zip and not {details.zip, details.city.lower()} & {*same}:
        out["zip"] = "The pages show another ZIP code for this address."
    return out


def _rows(state: ScanState, pages: list[OptOut]) -> list[dict[str, Any]]:
    shown = {decision_key(p.page): record for p, record, _ in seen_pages(state)}
    place, one = state.location_state or "", people.load(state.person)
    links = {site: [link] for site, link in site_links(state).items()}
    for page in people.requests_of(state):
        # only the page itself proves that it is gone
        if page.site in links and "://" in page.page and page.status != "gone":
            links[page.site].append(page.page)
    return [
        _row(p, book, links.get(p.site), shown.get(decision_key(p.page)), place, one)
        for p in pages
        if (book := playbook_of(p.site))
    ]


def _row(
    page: OptOut,
    playbook: Playbook,
    links: list[str] | None,
    record: BrokerRecord | None,
    place: str,
    person: people.Person,
) -> dict[str, Any]:
    need = _need(page, playbook)
    reads_mail = person.details.reads_mail == "Yes"
    user = BY_USER[need] if _step(page, playbook, reads_mail) == "list" else ""
    if need == "send" and not playbook.checked:
        user = "Do each step together with the agent: nobody tried them yet"
    # without a detail, all that a site asks for is missing
    look = {"add": page.lacks, "check": Details().lacks(playbook.needs)}
    row: dict[str, Any] = {
        "site": page.site,
        "name": playbook.name,
        "step": need,
        "user": user,
        "page": page.page,
        "since": f"{page.day}",
        "reason": page.reason,
        "correct": look.get(need, []),
    }
    if not page.page:
        return row | {"search": links}
    if need == "write" or playbook.way == "email":
        row["law"] = deletion_right(place)
        needs, said = ["page link", "name", *playbook.needs], person.details
        text = deletion_request(place, playbook.write_to, bool(person.helper), needs)
        letter = {"name": said.name, "city": said.city, "state": said.state}
        letter |= {"page link": page.page, "helper name": said.helper_name}
        for word, value in letter.items():
            text = text.replace(f"{{{word}}}", value)
        row["request"] = text
    if record:
        row["shows"] = record.model_dump(exclude={"url"})
    return row | {
        "form": playbook.optout,
        "needs": playbook.needs or ["page link"],
        "can_wait": playbook.can_wait,
        **playbook.model_dump(include=FACTS),
        "mail_from": playbook.mail_from or playbook.own,
    }


@change
def record(state: ScanState, said: SiteResult) -> ScanState:
    """Keep what a search found, or with a ``page`` what happened with its request.
    A page is ``gone`` if eidolon-browser saw it without the name, or the user says it.
    """
    said = SiteResult(**fields.fill(people.load(state.person), said.model_dump()))
    if not (playbook := playbook_of(said.site)):
        with people.edit(state.person) as one:
            if letters.record(one, said.site, said.status):
                return state
        if pages := of_user(said):
            return add_pages(state, pages)
        raise ValueError(
            f"there is no playbook for {said.site!r}. Record only a page whose link "
            "the user gave, with 'found' or 'gone'"
        )
    if said.page:
        return _request(state, playbook, said)
    return _search(state, playbook, said)


def of_user(said: SiteResult) -> list[SeenPage]:
    """The pages of a site without a playbook: the server asks the user about them."""
    gone = said.status == "gone" and said.page and not playbook_of(said.site)
    pages = [SeenPage(url=said.page, gone=True)] if gone else []
    if said.status == "found" and not playbook_of(said.site):
        pages = said.pages
    return [] if any(x.site for x in pages) else pages


def _request(state: ScanState, playbook: Playbook, said: SiteResult) -> ScanState:
    here = [p for p in people.requests_of(state) if p.site == playbook.site]
    was = _page(state, here, said.page)
    if said.status == "needs user":
        if was.status not in ("approved", "sent"):
            raise ValueError(f"{was.page} is {was.status!r}, so it has no step to do")
        by_user = {"by_user": True, "reason": said.reason}
        return _save(state, [was.model_copy(update=by_user)])
    if said.status == "gone":
        return _save(state, [was.without(datetime.now(timezone.utc))])
    new = was.to(said.status, playbook.days, reason=said.reason)
    if new.status == "sent" and was.playbook != version(playbook.site):
        raise ValueError(
            f"the playbook of {playbook.site} changed after the OK: ask again"
        )
    return _save(state, [new])


def _search(state: ScanState, playbook: Playbook, said: SiteResult) -> ScanState:
    """A search is the proof for each page of its site."""
    if (said.status == "found") != bool(said.pages):
        raise ValueError("give the pages of the search with 'found', and only then")
    if any(x.gone for x in said.pages):
        raise ValueError("record a page that is gone with its link in page")
    if wrong := [x.url for x in said.pages if x.site is not playbook]:
        raise ValueError(f"{wrong[0]} is not a page of {playbook.site}")
    if said.pages:
        state = add_pages(state, said.pages)
    past = people.load(state.person).optouts
    search = next((x for x in past if x.key == (playbook.site, "")), None)
    search = search or OptOut(site=playbook.site)
    if said.status == "needs user":
        by_user = {"by_user": True, "reason": said.reason}
        return _save(state, [search.model_copy(update=by_user)])
    if said.status not in ("found", "not found"):
        return _save(state, [search.to(said.status, reason=said.reason)])
    here = [p for p in pages_of(state, past) if p.site == playbook.site]
    seen = {decision_key(x.url) for x in said.pages}
    yours = [p for p in here if decision_key(p.page) in seen]
    # without one of them, each page is about another person
    new = search.to("found" if yours else "not found")
    lost = [
        p.without(new.changed_at)
        for p in here
        if p not in yours and p.status != "gone"
        # a page without a request can be one that the agent did not look at
        if not yours or p.status in ("sent", "confirmed")
    ]
    back = [p.model_copy(update={"missing": None}) for p in yours if p.missing]
    return _save(state, [*lost, *back, new])


def outcome(state: ScanState, said: SiteResult) -> list[str]:
    """What the pages of a result are now."""
    if not playbook_of(said.site):
        return [f"{said.site}: {said.status}"]
    now = {decision_key(p.page): p.status for p in people.requests_of(state)}
    links = [x.url for x in said.pages] or [said.page] * bool(said.page)
    pages = [f"{x}: {now.get(decision_key(x), 'another person')}" for x in links]
    return pages or [f"{said.site}: {said.status}"]


@change
def answer(
    state: ScanState,
    said: Mapping[tuple[str, str], bool | None],
    typed: people.Person | None = None,
) -> ScanState:
    """Keep what the user said: (the step of a page, the page) -> yes, no or nothing.
    A yes to "is this yours?" is also the OK for its request. For an undecided leak,
    the step is ``leak`` and the page one of its values. ``typed`` has the details
    that the user corrected in the same answer."""
    shown = {p.page: record for p, record, _ in seen_pages(state)}
    steps = {page: step for step, page in said if step not in ("leak", "letters")}
    books = {p.page: b for p in _asked(state, steps) if (b := playbook_of(p.site))}
    values = {page for step, page in said if step == "leak"}
    unsure = {v for x in to_close(state) for v in values_of(x)}
    pages = {p.page: _need(p, books[p.page]) for p in _asked(state, steps)}
    if steps != pages or not values <= unsure:
        raise ValueError("the pages changed during the question, so ask the user again")
    if typed:
        people.tell(typed, state.person)
    mine: dict[bool | None, list[str]] = {True: [], False: [], None: []}
    for (step, page), yes in said.items():
        if step == "ask":
            mine[yes].append(_value(page, shown.get(page)))
        if step == "leak":
            mine[yes].append(page)
    if typed or mine[True] or mine[False]:
        state = decide(state, mine[True], mine[False])
    new = [
        _answered(p, books[p.page], steps[p.page], said[steps[p.page], p.page])
        for p in _asked(state, steps)
    ]
    if ("letters", "letters") in said:
        with people.edit(state.person) as one:
            letters.decide(one, said["letters", "letters"])
    return _save(state, new)


def _asked(state: ScanState, pages: Collection[str]) -> list[OptOut]:
    return [p for p in people.requests_of(state) if p.page in pages]


def _value(page: str, record: BrokerRecord | None) -> str:
    """What the user decides about: a scan before 2026-12-28 can have no link."""
    address = next(iter(record.addresses), "") if record else ""
    return page if "/" in page else address or f"https://{page}"


def _answered(page: OptOut, playbook: Playbook, need: str, yes: bool | None) -> OptOut:
    if need == "gone" and yes:
        return page.to("gone", changed_at=page.missing)
    if need == "gone":
        # the user still sees it, so the site gets more time
        later = date.today() + timedelta(days=playbook.days)
        return page.model_copy(
            update={"missing": None, "check_on": page.check_on and later}
        )
    if not yes or page.lacks:
        return page.model_copy(update={"by_user": True})
    return page.to(
        "approved",
        playbook=version(page.site),
        fields=playbook.needs or ["page link"],
        receivers=playbook.domains,
    )


def _page(state: ScanState, pages: list[OptOut], page: str) -> OptOut:
    key, hide = decision_key(page), hider(state)
    if found := next((p for p in pages if decision_key(p.page) == key), None):
        return found
    # the link of a page can have a street, and then the user saw only its site
    if len(same := [p for p in pages if decision_key(hide(p.page)) == key]) == 1:
        return same[0]
    raise ValueError(f"{page} is not in this run: record the search that found it")


def _save(state: ScanState, new: list[OptOut]) -> ScanState:
    """Save the pages. The results lose those that are gone."""
    with people.edit(state.person) as person:
        person.add(people.Person(optouts=new))
    links = [x.page for x in new if x.status == "gone" and "/" in x.page]
    gone = [SeenPage(url=link, gone=True) for link in links]
    return add_pages(state, gone) if gone else state
