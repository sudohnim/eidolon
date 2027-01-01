"""The options of the command line program."""

import argparse
import os
import sys

from eidolon import config

#: command -> what it does
COMMANDS = {
    "scan": "Search what strangers find about a person",
    "answer": "Answer the open questions: who it is, what is theirs, the OK",
    "status": "Show the leaks, the requests and what waits for you",
    "delete": "Delete all data of a person, or the old scans",
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="eidolon",
        description="Find what strangers see about a person, and help to remove it.",
        epilog="Without a command, eidolon shows the status.",
    )
    commands = parser.add_subparsers(
        dest="command", metavar="command", required=True, title="commands"
    )
    for name, text in COMMANDS.items():
        command = commands.add_parser(name, help=text, description=f"{text}.")
        command.add_argument(
            "person",
            nargs="?",
            default="",
            help="The id or a part of the name. Default: the only person",
        )
    _scan_options(commands.choices["scan"])
    which = commands.choices["answer"].add_mutually_exclusive_group()
    which.add_argument(
        "--details", action="store_true", help="Correct the details of the person"
    )
    which.add_argument(
        "--again", action="store_true", help="Correct the answers that you gave"
    )
    commands.choices["status"].add_argument(
        "--full", action="store_true", help="Print the full report of the last scan"
    )
    delete = commands.choices["delete"]
    delete.add_argument(
        "--older-than",
        type=int,
        metavar="DAYS",
        help="Delete only the scans of this age. Default: of each person",
    )
    delete.add_argument("--yes", action="store_true", help="Do not ask")
    return parser


def _scan_options(p: argparse.ArgumentParser) -> None:
    p.add_argument("--email", metavar="ADDRESS", help="The email address of the person")
    p.add_argument("--phone", metavar="NUMBER", help="The phone number of the person")
    p.add_argument("--name", metavar="FULLNAME", help="The full name of the person")
    p.add_argument(
        "--username",
        metavar="USERNAME",
        help="A username that the person uses, without the @",
    )
    p.add_argument(
        "--city",
        metavar="CITY",
        help="The city of the person",
    )
    p.add_argument(
        "--state",
        metavar="STATE",
        help="The state of the person, such as CA or 'California'",
    )
    p.add_argument(
        "--zip",
        metavar="ZIP",
        help="The ZIP code of the person",
    )
    p.add_argument(
        "--mine",
        metavar="LINK_OR_ADDRESS",
        action="append",
        help="A link or an address of the person (repeatable, remembered)",
    )
    p.add_argument(
        "--not-mine",
        metavar="LINK_OR_ADDRESS",
        action="append",
        help="A leak that is about another person: remove it (repeatable, remembered)",
    )
    facts = p.add_argument_group(
        "facts to tell you apart from people with your name",
        "They are compared on this computer, no source gets them, and later scans "
        "remember them.",
    )
    for flag, dest, text in (
        ("--employer", "employers", "An employer of the person (repeatable)"),
        ("--school", "schools", "A school of the person (repeatable)"),
        (
            "--past-place",
            "past_places",
            "An earlier city, state or country (repeatable)",
        ),
        ("--relative", "relatives", "A relative of the person (repeatable)"),
    ):
        facts.add_argument(flag, dest=dest, metavar="NAME", action="append", help=text)
    facts.add_argument(
        "--middle-name",
        metavar="NAME",
        help="The middle name of the person, or its first letter",
    )
    facts.add_argument(
        "--birth-date",
        metavar="DATE",
        help="The birth date of the person, such as 1980-02-28, or only the year",
    )


def main(argv: list[str] | None = None) -> None:
    os.umask(0o077)  # reports hold personal data
    args = build_parser().parse_args((argv or sys.argv[1:]) or ["status"])
    config.validate()

    # the sources take a second to load, and --help does not need them
    from pydantic import ValidationError

    from eidolon import commands
    from eidolon.core.request import problems

    try:
        getattr(commands, args.command)(args)
    except ValidationError as e:
        sys.exit(f"Error: {problems(e)}")
    except (FileNotFoundError, ValueError) as e:
        sys.exit(f"Error: {e}")


if __name__ == "__main__":
    main()
