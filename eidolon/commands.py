"""What the program does with its options. ``main`` loads it after ``--help``."""

from __future__ import annotations

import argparse
import sys

from pydantic import ValidationError

from eidolon import fix
from eidolon.app import batch, optouts, runner
from eidolon.core import people
from eidolon.core.findings import Severity
from eidolon.core.logging import configure_logging, get_logger
from eidolon.core.request import ScanRequest, problems
from eidolon.core.state import ScanState
from eidolon.core.streets import hider
from eidolon.pipeline.look import site_links
from eidolon.report.sanitize import sanitize_inline
from eidolon.utils import counted

configure_logging()
logger = get_logger(__name__)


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
    sites, person = bool(site_links(state)), people.hint(state.person)
    if sites:
        print("\nPeople-search sites:", *optouts.counts(state), sep="\n  ")
    optout = f", then eidolon optout{person}" * sites
    print(f"\nNext: eidolon fix{person}{optout}")
    print(f"For the report: eidolon report{person}")


def _run_batch(args: argparse.Namespace) -> None:
    """--targets-file path: parse + scan every target concurrently."""
    try:
        with open(args.targets_file, "r", encoding="utf-8") as fh:
            lines = fh.readlines()
    except OSError as e:
        sys.exit(f"Error: cannot read the targets file: {e}")

    targets = []
    for number, line in enumerate(lines, 1):
        if not (line := line.strip()) or line.startswith("#"):
            continue
        try:
            targets.append(batch.parse_target(line))
        except ValueError as e:
            sys.exit(f"Error: line {number} of {args.targets_file}: {e}")
    if not targets:
        sys.exit(f"Error: {args.targets_file} has no targets.")

    logger.info(
        "Batch scan: %d targets, max_concurrency=%d", len(targets), args.max_concurrency
    )
    try:
        found = [_known(target) for target in targets]
        states = batch.run_batch(found, args.max_concurrency)
    except ValueError as e:
        sys.exit(f"Error: {e}")
    for state in states:
        logger.info("  complete: %d findings", len(state.findings))
        _print_end(state)
    if len(states) < len(targets):
        sys.exit(f"{len(targets) - len(states)} of {len(targets)} scans failed")


def _known(request: ScanRequest) -> str:
    """The id of this person. It asks one time who a new person is."""
    return people.remember(request, fix.consent(people.met(request))).id


def run(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    given = {k: v for k, v in vars(args).items() if k in ScanRequest.model_fields}
    if args.targets_file:
        if any(given.values()):
            parser.error("--targets-file cannot be combined with one target")
        _run_batch(args)
        return

    try:
        request = ScanRequest.model_validate(given)
    except ValidationError as e:
        parser.error(problems(e))

    try:
        person = _known(request)
    except ValueError as e:
        sys.exit(f"Error: {e}")
    logger.info("Starting OSINT pipeline")
    for c in request.identifiers():
        logger.info("  input: %s", c.type)
    state = runner.scan_person(person)
    logger.info("Pipeline complete")
    _print_end(state)
