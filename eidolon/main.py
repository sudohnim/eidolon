import argparse
import os
import shlex
import subprocess
import sys
import textwrap
import time

from pydantic import ValidationError

from eidolon import config
from eidolon.core import batch, repository, runner
from eidolon.core.authorization import Authorization
from eidolon.core.logging import configure_logging, get_logger
from eidolon.core.request import ScanRequest, problems
from eidolon.core.scope import Scope
from eidolon.report import render
from eidolon.report.text import LOCKED_INTRO

configure_logging()
logger = get_logger(__name__)


def _validate_concurrency(value: str) -> int:
    try:
        n = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("--max-concurrency must be an integer")
    if n < 1:
        raise argparse.ArgumentTypeError("--max-concurrency must be >= 1")
    return n


def _validate_hours(value: str) -> float:
    try:
        hours = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError("--every must be a number of hours")
    if not 1 <= hours <= 24 * 31:
        raise argparse.ArgumentTypeError("--every must be 1 to 744 hours")
    return hours


# ── CLI ───────────────────────────────────────────────────────────────────────


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="eidolon",
        description="Local privacy OSINT scanner. At least one input flag is required.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples (add --authorized-by and --reason to each one):
  eidolon --email target@example.com --phone +14155550100
  eidolon --name "John Smith" --city "San Francisco" --state CA
  eidolon --name "John Smith" --state CA --username jsmith
  eidolon --name "John Smith" --state CA --mine https://github.com/jsmith
  eidolon --targets-file targets.txt --max-concurrency 3
  eidolon --scope scope.toml
  eidolon --name "John Smith" --state CA --username jsmith --from jsmith --hide address
  eidolon --company "Example Inc" --domain example.com --every 24

targets.txt format: one target per line, "key:value" tokens separated by ';'
(values may contain spaces). Unknown keys are dropped with a warning.
  email:target@example.com
  name:John Smith;state:CA
  phone:+14155550100;name:Jane Doe
""",
    )
    p.add_argument("--email", metavar="ADDRESS", help="Target email address")
    p.add_argument("--phone", metavar="NUMBER", help="Target phone number")
    p.add_argument("--name", metavar="FULLNAME", help="Target full name")
    p.add_argument(
        "--username",
        metavar="USERNAME",
        help="A username that the target uses, without the @",
    )
    p.add_argument(
        "--city",
        metavar="CITY",
        help="Target city (used with --name for broker search)",
    )
    p.add_argument(
        "--state",
        metavar="STATE",
        help="Target state, e.g. CA or 'California'",
    )
    p.add_argument(
        "--zip",
        dest="zip_code",
        metavar="ZIP",
        help="Target zip code (used with --name for broker search)",
    )
    p.add_argument(
        "--org",
        dest="orgs",
        metavar="COMPANY_OR_WEBSITE",
        action="append",
        help="A company or website of the target, to look up too (repeatable)",
    )
    p.add_argument(
        "--mine",
        metavar="LINK_OR_ADDRESS",
        action="append",
        help="A profile link or address that is the target's (repeatable, remembered)",
    )
    p.add_argument(
        "--not-mine",
        metavar="LINK_OR_ADDRESS",
        action="append",
        help="A result that is not the target's: remove it (repeatable, remembered)",
    )
    facts = p.add_argument_group(
        "facts to tell you apart from people with your name",
        "They are compared on this computer, no source gets them, and later scans "
        "remember them.",
    )
    for flag, dest, text in (
        ("--employer", "employers", "An employer of the target (repeatable)"),
        ("--school", "schools", "A school of the target (repeatable)"),
        (
            "--past-place",
            "past_places",
            "An earlier city, state or country (repeatable)",
        ),
    ):
        facts.add_argument(flag, dest=dest, metavar="NAME", action="append", help=text)
    facts.add_argument(
        "--middle-name",
        metavar="NAME",
        help="The middle name of the target, or its first letter",
    )
    facts.add_argument(
        "--birth-year",
        metavar="YEAR",
        help="The birth year of the target",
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
        help="Path to a targets file (one target per line, see epilog) for batch scans",
    )
    p.add_argument(
        "--scope",
        metavar="FILE",
        help="Scope file (see scope.example.toml): look up its hosts and their CVEs. "
        "With --company, its active tools test its hosts too, and the scan covers the "
        "people in its staff domains",
    )
    company = p.add_argument_group("company scan")
    company.add_argument(
        "--company", metavar="NAME", help="Find what this company has online"
    )
    company.add_argument(
        "--domain",
        metavar="DOMAIN",
        action="append",
        help="A domain that the company owns (repeatable). To remove a wrong domain "
        "from the report, use --not-mine",
    )
    company.add_argument(
        "--every",
        metavar="HOURS",
        type=_validate_hours,
        help="Scan again every HOURS hours, and tell you only what is new. The program "
        "in EIDOLON_ALERT_COMMAND gets the alert as text on stdin",
    )
    p.add_argument(
        "--max-concurrency",
        metavar="N",
        type=_validate_concurrency,
        default=3,
        help="Concurrent scans when running --targets-file (default: 3)",
    )
    p.add_argument(
        "--authorized-by",
        metavar="OPERATOR",
        required=True,
        help="Operator attesting this scan is authorized (required; audit-logged)",
    )
    p.add_argument(
        "--reason",
        metavar="REASON",
        required=True,
        help="Why this target is being scanned (required; audit-logged)",
    )
    return p


def _print_report(scan_id: str) -> None:
    print(render(repository.load(scan_id)))
    print(f"Saved to: {repository.scan_path(scan_id)}")


def _print_skipped(sources: list[str]) -> None:
    if not sources:
        return
    red, reset = ("\033[1;31m", "\033[0m") if sys.stdout.isatty() else ("", "")
    bar = "=" * 78
    print(f"\n{red}{bar}\n{len(sources)} SOURCES SKIPPED\n{bar}{reset}")
    print(textwrap.fill(LOCKED_INTRO, 78) + "\n")
    for source in sources:
        print(f"{red}[SKIPPED]{reset} {source.replace(' SKIPPED.', '', 1)}")
    print(f"{red}{bar}{reset}")


def _print_failed(sources: list[str]) -> None:
    for source in sources:
        print(f"[FAILED] {source.replace(' FAILED.', '', 1)}")


def _run_batch(args: argparse.Namespace) -> None:
    """--targets-file path: parse + scan every target concurrently."""
    try:
        with open(args.targets_file, "r", encoding="utf-8") as fh:
            lines = fh.readlines()
    except OSError as e:
        logger.error("cannot read targets file %s: %s", args.targets_file, e)
        sys.exit(1)

    targets: list[dict[str, str]] = []
    target_lines: list[int] = []
    for lineno, line in enumerate(lines, start=1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        target = batch.parse_target_line(line)
        if not target:
            logger.warning("targets-file line %d: no valid keys, skipped", lineno)
            continue
        targets.append(target)
        target_lines.append(lineno)

    if not targets:
        logger.error("targets file %s contained no valid targets", args.targets_file)
        sys.exit(1)

    # per-line fields must already satisfy the name/location rule per target
    for lineno, target in zip(target_lines, targets):
        if "name" in target and not any(
            k in target for k in ("city", "state", "zip_code")
        ):
            logger.error(
                "targets-file line %d: --name target needs at least one of "
                "city/state/zip",
                lineno,
            )
            sys.exit(1)

    logger.info(
        "Batch scan: %d targets, max_concurrency=%d", len(targets), args.max_concurrency
    )
    states = batch.run_batch(
        targets,
        args.max_concurrency,
        authorization=Authorization(operator=args.authorized_by, reason=args.reason),
    )
    for state in states:
        logger.info(
            "  complete scan_id=%s target=%r findings=%d",
            state.run_id,
            state.classifications[0].value,
            len(state.findings),
        )
        _print_report(state.run_id)
    _print_failed(list(dict.fromkeys(x for s in states for x in s.failed_sources())))
    _print_skipped(list(dict.fromkeys(x for s in states for x in s.skipped_sources())))
    if len(states) < len(targets):
        sys.exit(f"{len(targets) - len(states)} of {len(targets)} scans failed")


def _alert(result: runner.ScanResult) -> None:
    """The count goes to the screen; the details go to the user's own program."""
    logger.info("%d new assets and risks: %s", len(result.alerts), result.scan_id)
    command = config.get("EIDOLON_ALERT_COMMAND")
    if command and result.alerts:
        hint = f"For the report: eidolon report {result.scan_id}"
        text = "\n".join([*result.alerts, hint])
        done = subprocess.run(shlex.split(command), input=text, text=True)
        if done.returncode:
            logger.error("the alert command failed (exit %d)", done.returncode)


def _run_company(args: argparse.Namespace) -> None:
    def scan() -> runner.ScanResult:
        return runner.run_company_scan(
            args.company,
            args.domain or [],
            args.not_mine,
            scope=Scope.load(args.scope) if args.scope else None,
            authorization=Authorization(
                operator=args.authorized_by, reason=args.reason
            ),
        )

    try:
        result = scan()
    except ValueError as e:
        sys.exit(f"Error: {e}")
    _print_report(result.scan_id)
    _print_failed(result.failed_sources)
    _print_skipped(result.skipped_sources)
    _alert(result)
    while args.every:
        logger.info("next scan in %g hours", args.every)
        time.sleep(args.every * 3600)
        try:
            _alert(scan())
        except Exception as e:  # one bad scan must not end the schedule
            logger.error("the scan failed: %s", config.scrub(str(e)))


def main():
    os.umask(0o077)  # reports hold personal data
    if sys.argv[1:2] in (["fix"], ["verify"], ["report"]):
        from eidolon import fix

        return fix.main(sys.argv[1:])
    config.validate()

    parser = _build_parser()
    args = parser.parse_args()

    given = {k: getattr(args, k) for k in ScanRequest.model_fields}
    if args.company or args.domain or args.every:
        others = [v for k, v in given.items() if v and k != "not_mine"]
        if not (args.company and args.domain):
            sys.exit("Error: a company scan needs --company and --domain.")
        if args.targets_file or others:
            sys.exit("Error: --company cannot be combined with other targets.")
        _run_company(args)
        return

    if args.scope:
        if args.targets_file or any(given.values()):
            sys.exit("Error: --scope cannot be combined with other targets.")
        try:
            result = runner.run_scope_scan(
                Scope.load(args.scope),
                Authorization(operator=args.authorized_by, reason=args.reason),
            )
        except ValueError as e:
            sys.exit(f"Error: {e}")
        _print_report(result.scan_id)
        _print_failed(result.failed_sources)
        _print_skipped(result.skipped_sources)
        return

    if args.targets_file:
        if any(given.values()):
            parser.error("--targets-file cannot be combined with one target")
        _run_batch(args)
        return

    try:
        request = ScanRequest.model_validate(given)
    except ValidationError as e:
        parser.error(problems(e))

    # Location flags only make sense alongside --name
    if any([request.city, request.state, request.zip_code]) and not request.name:
        print(
            "Warning: --city/--state/--zip have no effect without --name. Continuing."
        )

    logger.info("Starting OSINT pipeline")
    for c in request.identifiers():
        logger.info("  %-5s: %s", c.type, c.value)

    result = runner.run_scan(
        request, Authorization(operator=args.authorized_by, reason=args.reason)
    )
    logger.info("Pipeline complete (scan_id=%s)", result.scan_id)
    _print_report(result.scan_id)
    _print_failed(result.failed_sources)
    _print_skipped(result.skipped_sources)


if __name__ == "__main__":
    main()
