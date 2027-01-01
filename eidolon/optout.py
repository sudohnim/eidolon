"""The loop for the sites on the command line: the user moves the browser."""

from __future__ import annotations

import csv
import io
import textwrap
import webbrowser
from collections.abc import Callable
from typing import Any

from eidolon.app import optouts, runner
from eidolon.core import people
from eidolon.core.optout import Result
from eidolon.core.pages import SeenPage
from eidolon.core.playbooks import playbook_of, steps_for
from eidolon.core.state import ScanState
from eidolon.core.streets import hider
from eidolon.mcp import questions
from eidolon.pipeline.closing import safe_link
from eidolon.report.sanitize import sanitize_inline
from eidolon.sources.registry import resolve_name

Row = dict[str, Any]
#: asks a question, and gives one of the keys or q
Ask = Callable[[str, str], str]
#: what one answer decides about one page
QUESTIONS = {
    "ask": "Is this page about {}? A yes is also the OK for the request.",
    "gone": "A search did not show this page. Is it gone?",
}
#: the answers of each step: the key, the text and the status
ANSWERS: dict[str, dict[str, tuple[str, Result]]] = {
    "search": {
        "f": ("[f]ound", "found"),
        "n": ("[n]ot found", "not found"),
        "w": ("does not [w]ork", "broken"),
    },
    "send": {
        "s": ("the site [s]hows its confirmation", "sent"),
        "r": ("[r]efused", "refused"),
        "w": ("does not [w]ork", "broken"),
    },
    "confirm": {
        "c": ("[c]onfirmed", "confirmed"),
        "r": ("[r]efused", "refused"),
        "w": ("does not [w]ork", "broken"),
    },
}


def results(state: ScanState) -> str:
    """The sites, the states and the dates as CSV, without a fact of the person."""
    out = io.StringIO()
    rows = csv.writer(out, lineterminator="\n")
    rows.writerow(["site", "state", "since", "next search", "playbook"])
    for x in optouts.results(state):
        day = f"{x.changed_at.astimezone():%Y-%m-%d}"
        rows.writerow([x.site, x.shown, day, x.check_on or "", x.playbook])
    return out.getvalue()


def run(state: ScanState, ask: Ask) -> None:
    """Do the next step until nothing is left, or the user stops."""
    later: set[str] = set()
    print(f"\n{optouts.status(state)}")
    if drop := optouts.next_step(state)["drop"]:
        print(f"\nOne request goes to each registered broker: {drop}")
    while True:
        now = optouts.next_step(state, later)
        step, hide = now["step"], hider(state)
        # the page itself is the name of the row
        rows = [
            hide(r) | {"page": r["page"], "link": hide(r["page"])} for r in now["sites"]
        ]
        if not rows:
            break
        if step in ("approve", "list"):
            step = rows[0]["step"]
            rows = [row for row in rows if row["step"] == step]
        left = ", ".join(f"{name}: {count}" for name, count in now["left"].items())
        print(f"\nLEFT  {left}")
        if step in QUESTIONS:
            _show(state.person, step, rows[:1])
            text = QUESTIONS[step].format(questions.you(people.load(state.person)))
            answer = ask(f"  {text} [y]es  [n]o  [l]ater  [q]uit:", "ynl")
            if answer == "q":
                return
            if answer == "l":
                later.add(rows[0]["page"])
            else:
                state = optouts.answer(state, {(step, rows[0]["page"]): answer == "y"})
        elif step in ("approve", "add", "check"):
            if _batch(state.person, step, rows, ask):
                yes = {(step, row["page"]): True for row in rows}
                state = optouts.answer(state, yes)
            else:
                later |= {row["page"] for row in rows}
        elif step == "write":
            for row in rows:
                _write(row)
                later.add(row["page"])
        else:
            answer = _site(step, rows[0], ask)
            if answer == "q":
                return
            if answer == "l":
                later.add(rows[0]["page"] or rows[0]["site"])
            else:
                state = _record(state, rows[0], ANSWERS[step][answer][1])
    print(f"\n{'The rest is for later' if later else optouts.STEPS['wait']}.")
    if now["next_search"]:
        print(f"Run 'eidolon optout' again on {now['next_search']}.")


def _site(step: str, row: Row, ask: Ask) -> str:
    print(f"\n{row['name']}  {sanitize_inline(row['link'] or row['site'])}")
    links = row.get("search") or [row["form"]]
    if step == "send" and (playbook := playbook_of(row["site"])):
        text = "\n\n".join(steps_for(playbook).values())
        print("\n".join(f"  {line}" for line in text.splitlines()))
        if playbook.way == "email":
            print("\n" + textwrap.indent(row["request"], "  | ", lambda _: True))
    if step == "confirm":
        minutes = row["link_minutes"]
        works = f" It works for {minutes} minutes." * bool(minutes)
        print(f"  The site confirms by {row['confirm_by']}.{works}")
        links = []
    options = ANSWERS[step]
    texts, keys = [text for text, _ in options.values()], "".join(options)
    if links := [x for x in links if safe_link(x)]:
        print("\n".join(f"  {x}" for x in links))
        texts, keys = ["[o]pen the page", *texts], keys + "o"
    while True:
        said = ask(f"  {'  '.join(texts)}  [l]ater  [q]uit:", keys + "l")
        if said != "o":
            return said
        for link in links:
            webbrowser.open(link)


def _record(state: ScanState, row: Row, status: Result) -> ScanState:
    said = optouts.SiteResult(site=row["site"], status=status, page=row["page"])
    if status == "found":
        if not (pages := _pages(state, row["site"])):
            return state
        said.pages = [page for page, _ in pages]
        state = optouts.record(state, said)
        mine, others = ([p.url for p, yes in pages if yes is x] for x in (True, False))
        return runner.decide(state, mine, others)
    if status == "refused":
        said.reason = _read("  What did the site say? ")[:500]
    state = optouts.record(state, said)
    if status != "not found":
        return state
    # the user looked at the site, so nobody asks them again
    here = [p for p in people.requests_of(state) if p.site == row["site"]]
    return optouts.answer(state, {("gone", p.page): True for p in here if p.missing})


def _read(question: str) -> str:
    try:
        return input(question).strip()
    except EOFError:
        return ""


def _pages(state: ScanState, site: str) -> list[tuple[SeenPage, bool]]:
    """The pages that the user found, and if each one is about them."""
    name, out = resolve_name(state) or "", []
    who = questions.you(people.load(state.person))
    while url := _read("  Link of a page with the name (Enter: no more): "):
        address = _read("  An address on it (Enter: none): ")
        try:
            page = SeenPage(url=url, name=name, addresses=[address] if address else [])
        except ValueError:
            print("  Give the full link, with https://")
            continue
        if not (page.site and page.site.site == site):
            print(f"  This is no page of {site}.")
            continue
        mine = _read(f"  Is this page about {who}? [y]es [n]o: ").lower()
        out.append((page, mine[:1] == "y"))
    return out


def _show(person: str, step: str, rows: list[Row]) -> None:
    """The pages, and what their sites get in a request."""
    for row in rows:
        shows = row.get("shows") or {}
        facts = [row["link"], shows.get("name"), shows.get("age")]
        facts += [*shows.get("addresses", [])[:3], *shows.get("relatives", [])[:3]]
        print(f"\n  {row['name']}  {sanitize_inline(', '.join(filter(None, facts)))}")
        print(f"    goes to: {', '.join(row['domains'])}")
    if step != "gone":
        values = questions.what_sites_get(people.load(person), rows)
        print("\n" + textwrap.indent(values, "  "))


def _batch(person: str, step: str, rows: list[Row], ask: Ask) -> bool:
    """If the user gives the OK for these requests."""
    if step == "add":
        names = ", ".join(dict.fromkeys(x for row in rows for x in row["correct"]))
        print(f"\nSome sites need more details: {names}.")
        print(f"  To give them, run 'eidolon start {person}'.")
        return False
    if step == "check":
        print("\nThese sites found nobody with these details.")
        print(f"  To correct them first, run 'eidolon start {person}'.")
    print("\nTHE BATCH")
    _show(person, step, rows)
    return ask("\nDo you want to send these requests? [y]es [n]o:", "yn") == "y"


def _write(row: Row) -> None:
    print(f"\n{row['name']} refused: {sanitize_inline(row['reason']) or 'no reason'}.")
    print(f"  You can write to the site, and name {sanitize_inline(row['link'])}.")
    print(f"  {row['law']}.\n")
    print(textwrap.indent(row["request"], "  | ", lambda _: True))
