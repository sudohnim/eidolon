"""The commands of the terminal. ``main`` loads them after ``--help``."""

from __future__ import annotations

import argparse
import asyncio
from datetime import datetime, timedelta, timezone

from eidolon import terminal
from eidolon.app import optouts, runner
from eidolon.core import people, repository
from eidolon.core.findings import Severity
from eidolon.core.logging import configure_logging
from eidolon.core.request import ScanRequest
from eidolon.core.state import ScanState
from eidolon.core.streets import hider
from eidolon.mcp import dialog, page
from eidolon.pipeline.look import site_links
from eidolon.report import render
from eidolon.report.sanitize import sanitize_inline
from eidolon.utils import counted

configure_logging()


def scan(args: argparse.Namespace) -> None:
    """Scan a known person, or the one of the options. A new person gets the form."""
    given = {k: v for k, v in vars(args).items() if k in ScanRequest.model_fields and v}
    if given and args.person:
        raise ValueError("give a known person or the options, not both")
    if given:
        request = ScanRequest.model_validate(given)
        one = people.remember(request, _consent(people.met(request)))
    else:
        one = people.meant(args.person)
        one = one if one.id else asyncio.run(dialog.start(terminal.ask, args.person))
        people.allow(one.id, _consent(one))
    _print_end(runner.scan_person(one.id))


def _consent(one: people.Person) -> people.Consent:
    return asyncio.run(dialog.consent(terminal.ask, one, "scan"))


def _print_end(state: ScanState) -> None:
    """The counts, the three worst leaks and the next commands."""
    hide, order = hider(state), [*Severity]
    who = state.classifications[0].value if state.classifications else "unknown"
    leaks = [x for x in state.leaks if x.status == "open"]
    leaks.sort(key=lambda x: order.index(x.severity))
    critical = sum(x.severity == Severity.CRITICAL for x in leaks)
    count = f"{counted(len(leaks), 'open leak')}, {critical} critical"
    print(f"\n{who}: {count}")
    for number, leak in enumerate(leaks[:3], 1):
        print(f"  {number}. {sanitize_inline(hide(leak.leak))}")
    if unclear := sum(x.status == "undecided" for x in state.leaks):
        print(f"{unclear} more can be about another person.")
    if missed := len(state.skipped_sources() + state.failed_sources()):
        print(
            f"{counted(missed, 'source')} gave no answer, so there can be more leaks."
        )
    person = people.hint(state.person)
    if site_links(state):
        print("\nPeople-search sites:", *optouts.counts(state), sep="\n  ")
    print(f"\nFor the open questions: eidolon answer{person}")
    print(f"For all leaks: eidolon status{person}")


def answer(args: argparse.Namespace) -> None:
    """Ask what the server asks: the details of the person, or what waits for them."""
    one = people.meant(args.person)
    if args.details or not one.id:
        one = asyncio.run(dialog.start(terminal.ask, args.person))
        file = repository.folder(one.id) / "details.toml"
        return print(
            f"\nSaved: {sanitize_inline(one.label)}. You can also change {file}"
        )
    try:
        state = asyncio.run(dialog.approve(terminal.ask, one.id, args.again))
    except optouts.NothingWaits:
        return print("No question waits for you.")
    print(f"\nSaved. Your AI client can go on.\n\n{optouts.status(state)}")


def status(args: argparse.Namespace) -> None:
    if not people.everyone():
        return print("Eidolon knows nobody yet. To start: eidolon scan")
    one = people.named(args.person)
    if args.full:
        return print(render(repository.load(one.id)))
    print(page.status(runner.state_of(one.id)))


def delete(args: argparse.Namespace) -> None:
    if args.older_than is None:
        one = people.named(args.person)
        what = f"all data of {sanitize_inline(one.label)}"
        if args.yes or terminal.yes(f"Delete {what} for good?"):
            people.delete(one.id)
            print(f"Deleted: {what}.")
        return
    if args.older_than < 1:
        raise ValueError("--older-than needs 1 day or more")
    last = datetime.now(timezone.utc) - timedelta(days=args.older_than)
    who = [people.named(args.person)] if args.person else people.everyone()
    every = [x for one in who for x in repository.scans(one.id)]
    old = [x for x in every if x.name < repository.file_name(last)]
    if not old:
        raise ValueError("there is no such scan")
    what = counted(len(old), "scan")
    if args.yes or terminal.yes(f"Delete {what} for good?"):
        for path in old:
            # an older version wrote reports next to the scan
            for file in path.parent.glob(f"{path.stem}*"):
                file.unlink()
        print(f"Deleted: {what}.")
