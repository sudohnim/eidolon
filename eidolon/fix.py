"""The commands for a person: answer, verify, report and delete."""

from __future__ import annotations

import argparse
import asyncio
import sys
from datetime import datetime, timedelta, timezone

from eidolon import terminal
from eidolon.app import optouts, runner
from eidolon.core import people, repository
from eidolon.core.findings import Severity
from eidolon.core.state import ScanState
from eidolon.core.streets import hider
from eidolon.mcp import dialog
from eidolon.pipeline.closing import due
from eidolon.pipeline.look import site_links
from eidolon.report.sanitize import sanitize_inline
from eidolon.utils import counted


def consent(one: people.Person) -> people.Consent:
    """What the user said about this person. It asks only one time."""
    return asyncio.run(dialog.consent(terminal.ask, one, "scan"))


def print_end(state: ScanState) -> None:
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
    print(f"For the report: eidolon report{person}")


def _answer(args: argparse.Namespace) -> None:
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


def _delete(args: argparse.Namespace) -> None:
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


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="eidolon")
    commands = parser.add_subparsers(dest="command", required=True)
    for name, text in (
        ("answer", "Answer the open questions of Eidolon"),
        ("verify", "Scan again, and show which leaks are closed"),
        ("report", "Print the report of the last scan"),
        ("delete", "Delete all data of a person, or the old scans"),
    ):
        command = commands.add_parser(name, help=text, description=text)
        command.add_argument(
            "person",
            nargs="?",
            default="",
            help="The id or a part of the name. Default: the only person",
        )
    which = commands.choices["answer"].add_mutually_exclusive_group()
    which.add_argument(
        "--details", action="store_true", help="Correct the details of the person"
    )
    which.add_argument(
        "--again", action="store_true", help="Correct the answers that you gave"
    )
    delete = commands.choices["delete"]
    delete.add_argument(
        "--older-than",
        type=int,
        metavar="DAYS",
        help="Delete only the scans of this age. Default: of each person",
    )
    delete.add_argument("--yes", action="store_true", help="Do not ask")
    commands.choices["verify"].add_argument(
        "--due",
        action="store_true",
        help="Scan only if a change is old enough to check. Use it in a daily job",
    )
    return parser


def main(argv: list[str]) -> None:
    args = build_parser().parse_args(argv)
    try:
        _run(args)
    except (FileNotFoundError, ValueError) as e:
        sys.exit(f"Error: {e}")


def _run(args: argparse.Namespace) -> None:
    if args.command == "delete":
        return _delete(args)
    if args.command == "answer":
        return _answer(args)
    if args.command == "report":
        from eidolon.report import render

        return print(render(repository.load(people.named(args.person).id)))
    state = runner.plan_of(args.person)
    if args.due and not due(state):
        return print("No change is due for a check.")
    one = people.load(state.person)
    people.allow(one.id, consent(one))
    print_end(runner.scan_person(one.id))
