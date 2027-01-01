"""The opt-out loop on the command line: the user moves the browser."""

from __future__ import annotations

import csv
import io
import textwrap
import webbrowser
from collections.abc import Callable
from typing import Any

from eidolon.app import optouts, runner
from eidolon.core.optout import Approval, Result
from eidolon.core.pages import SeenPage
from eidolon.core.playbooks import playbook_of
from eidolon.core.state import ScanState
from eidolon.core.streets import hider
from eidolon.pipeline.closing import safe_link
from eidolon.report.sanitize import sanitize_inline
from eidolon.sources.registry import resolve_name

Row = dict[str, Any]
#: asks a question, and gives one of the keys or q
Ask = Callable[[str, str], str]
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


def show_due(state: ScanState) -> None:
    """What is due now, for a daily job. Asks nothing, and starts no scan."""
    _came_back(optouts.next_step(state)["came_back"])
    due = optouts.due(state)
    for step, names in due.items():
        print(f"{step.upper()}: {', '.join(names)}")
    if due:
        print("\nRun 'eidolon optout' to continue.")
    else:
        day = optouts.next_search(state)
        print("No site is due." + f" The next search is on {day}." * bool(day))


def _came_back(names: list[str]) -> None:
    if names:
        print(f"\nCAME BACK: {', '.join(names)}")


def results(state: ScanState) -> str:
    """The sites, the results and the dates as CSV, without a fact of the person."""
    out = io.StringIO()
    rows = csv.writer(out, lineterminator="\n")
    rows.writerow(["site", "result", "since", "next search", "playbook"])
    for x in optouts.results(state):
        day = f"{x.changed_at.astimezone():%Y-%m-%d}"
        rows.writerow([x.site, x.status, day, x.check_on or "", x.playbook])
    return out.getvalue()


def run(state: ScanState, ask: Ask) -> None:
    """Do the next step until nothing is left, or the user stops."""
    later: set[str] = set()
    first = optouts.next_step(state)
    _came_back(first["came_back"])
    if first["drop"]:
        print(f"\nOne request goes to each registered broker: {first['drop']}")
    while True:
        now = optouts.next_step(state, later)
        step, hide = now["step"], hider(state)
        # the page itself is the name of the row
        rows = [
            hide(r) | {"page": r["page"], "link": hide(r["page"])} for r in now["sites"]
        ]
        if step == "wait":
            break
        if step == "list":
            step = rows[0]["step"]
        left = ", ".join(f"{name}: {count}" for name, count in now["left"].items())
        print(f"\nLEFT  {left}")
        if step == "ask":
            print(f"\n{rows[0]['name']}  {_shows(rows[0])}")
            answer = ask(
                "  Is this page about you? [y]es  [n]o  [l]ater  [q]uit:", "ynl"
            )
            if answer == "q":
                return
            if answer == "l":
                later.add(rows[0]["page"])
            else:
                state = _decide(state, rows[0]["value"], answer == "y")
        elif step in ("approve", "check"):
            if batch := _batch(step, rows, ask):
                state = optouts.approve(state, batch)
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
    print("\nThe rest is for later." if later else f"\n{now['do']}.")
    if now["next_search"]:
        print(f"Run 'eidolon optout' again on {now['next_search']}.")


def _site(step: str, row: Row, ask: Ask) -> str:
    print(f"\n{row['name']}  {sanitize_inline(row['link'] or row['site'])}")
    link = row.get("search") or row["form"]
    if step == "send" and (playbook := playbook_of(row["site"])):
        print("\n".join(f"  {line}" for line in playbook.steps.splitlines()))
        if playbook.way == "email":
            print("\n" + textwrap.indent(row["request"], "  | ", lambda _: True))
    if step == "confirm":
        minutes = row["link_minutes"]
        works = f" It works for {minutes} minutes." * bool(minutes)
        print(f"  The site confirms by {row['confirm_by']}.{works}")
        link = ""
    options = ANSWERS[step]
    texts, keys = [text for text, _ in options.values()], "".join(options)
    if safe_link(link):
        print(f"  {link}")
        texts, keys = ["[o]pen the page", *texts], keys + "o"
    while True:
        said = ask(f"  {'  '.join(texts)}  [l]ater  [q]uit:", keys + "l")
        if said != "o":
            return said
        webbrowser.open(link)


def _record(state: ScanState, row: Row, status: Result) -> ScanState:
    reason = ""
    if status == "found":
        if not (pages := _pages(state)):
            return state
        for page, mine in pages:
            state = runner.add_page(state, page, False)
            state = _decide(state, page.url, mine)
    elif status == "refused":
        reason = _read("  What did the site say? ")[:500]
    return optouts.record(state, row["site"], status, row["page"], reason)


def _read(question: str) -> str:
    try:
        return input(question).strip()
    except EOFError:
        return ""


def _pages(state: ScanState) -> list[tuple[SeenPage, bool]]:
    """The pages that the user found, and if each one is about them."""
    name, out = resolve_name(state) or "", []
    while url := _read("  Link of a page with your name (Enter: no more): "):
        address = _read("  An address on it (Enter: none): ")
        try:
            page = SeenPage(url=url, name=name, addresses=[address] if address else [])
        except ValueError:
            print("  Give the full link, with https://")
            continue
        if not page.site:
            print("  This site has no playbook.")
            continue
        mine = _read("  Is this page about you? [y]es [n]o: ").lower()
        out.append((page, mine[:1] == "y"))
    return out


def _decide(state: ScanState, value: str, mine: bool) -> ScanState:
    return runner.decide(state, [value] if mine else [], [] if mine else [value])


def _shows(row: Row) -> str:
    shows = row.get("shows") or {}
    facts = [row["link"], shows.get("name"), shows.get("age")]
    facts += [*shows.get("addresses", [])[:3], *shows.get("relatives", [])[:3]]
    return sanitize_inline(", ".join(filter(None, facts)))


def _batch(step: str, rows: list[Row], ask: Ask) -> list[Approval]:
    """The requests that the user approved, or none."""
    if step == "check":
        print("\nThese sites know nobody with your details. Compare them first.")
    print("\nTHE BATCH")
    batch = []
    for row in rows:
        item = Approval(
            page=row["page"],
            fields=row["needs"] or ["page link"],
            receivers=row["domains"],
        )
        batch.append(item)
        print(f"\n  {row['name']}  {_shows(row)}")
        print(f"    needs: {', '.join(item.fields)}")
        print(f"    goes to: {', '.join(item.receivers)}")
    said = ask("\nDo you want to send these requests? [y]es [n]o:", "yn")
    return batch if said == "y" else []


def _write(row: Row) -> None:
    print(f"\n{row['name']} refused: {sanitize_inline(row['reason']) or 'no reason'}.")
    print(f"  You can write to the site, and name {sanitize_inline(row['link'])}.")
    print(f"  {row['law']}.\n")
    print(textwrap.indent(row["request"], "  | ", lambda _: True))
