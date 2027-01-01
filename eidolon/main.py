"""The options of the command line program."""

import argparse
import os
import sys

from eidolon import config

#: the words that start a command. All other options start a scan
COMMANDS = {
    *("start", "fix", "optout", "verify", "report", "delete"),
    *("undo", "mail-filter"),
}


def _validate_concurrency(value: str) -> int:
    try:
        n = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("--max-concurrency must be an integer")
    if n < 1:
        raise argparse.ArgumentTypeError("--max-concurrency must be >= 1")
    return n


# ── CLI ───────────────────────────────────────────────────────────────────────


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="eidolon",
        description="Find what strangers see about a person. Give one detail or more.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  eidolon --email jane@example.com --phone +14155550100
  eidolon --name "John Smith" --city "San Francisco" --state CA
  eidolon --name "John Smith" --state CA --username jsmith
  eidolon --name "John Smith" --state CA --mine https://github.com/jsmith
  eidolon --targets-file targets.txt --max-concurrency 3
  eidolon --name "John Smith" --state CA --username jsmith --from jsmith --hide address

targets.txt has one person on each line. The keys are the names of the flags, and
a ';' separates them. A key can come two times when its flag is repeatable.
  email:jane@example.com
  name:John Smith;state:CA;hide:address;hide:phone
  phone:+14155550100;name:Jane Doe
""",
    )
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
        "--org",
        dest="orgs",
        metavar="COMPANY_OR_WEBSITE",
        action="append",
        help="A company to look up too, or a website of the person (repeatable)",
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
    closing = p.add_argument_group(
        "close the leaks",
        "The report shows how a stranger gets to a private fact, and the easiest "
        "changes that stop it. Then use 'eidolon fix' and 'eidolon verify'.",
    )
    closing.add_argument(
        "--hide",
        metavar="FACT",
        action="append",
        help="What must stay private: address, phone, email, name, employer or "
        "relatives (repeatable, remembered)",
    )
    closing.add_argument(
        "--from",
        dest="start_from",
        metavar="IDENTIFIER",
        action="append",
        help="What the stranger knows: an identifier of this scan. Without it, each "
        "one (repeatable, remembered)",
    )
    p.add_argument(
        "--targets-file",
        metavar="FILE",
        help="The path of a file with one person on each line, as below",
    )
    p.add_argument(
        "--max-concurrency",
        metavar="N",
        type=_validate_concurrency,
        default=3,
        help="Concurrent scans when running --targets-file (default: 3)",
    )
    return p


def main():
    os.umask(0o077)  # reports hold personal data
    if set(sys.argv[1:2]) & COMMANDS:
        from eidolon import fix

        return fix.main(sys.argv[1:])
    config.validate()

    parser = build_parser()
    args = parser.parse_args()

    # the sources take a second to load, and --help does not need them
    from eidolon import commands

    commands.run(args, parser)


if __name__ == "__main__":
    main()
