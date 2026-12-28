"""What the program does with its options. ``main`` loads it after ``--help``."""

from __future__ import annotations

import argparse
import sys
import textwrap

from pydantic import ValidationError

from eidolon.app import batch, runner
from eidolon.core import repository
from eidolon.core.authorization import Authorization
from eidolon.core.logging import configure_logging, get_logger
from eidolon.core.request import ScanRequest, problems
from eidolon.report import render
from eidolon.report.text import INCOMPLETE

configure_logging()
logger = get_logger(__name__)


def _print_report(scan_id: str) -> None:
    print(render(repository.load(scan_id)))
    print(f"Saved to: {repository.scan_path(scan_id)}")


def _print_skipped(sources: list[str]) -> None:
    if not sources:
        return
    red, reset = ("\033[1;31m", "\033[0m") if sys.stdout.isatty() else ("", "")
    bar = "=" * 78
    print(f"\n{red}{bar}\nSKIPPED SOURCES: {len(sources)}\n{bar}{reset}")
    print(textwrap.fill(INCOMPLETE, 78) + "\n")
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
    states = batch.run_batch(
        targets,
        args.max_concurrency,
        authorization=Authorization(operator=args.authorized_by, reason=args.reason),
    )
    for state in states:
        logger.info(
            "  complete scan_id=%s findings=%d",
            state.run_id,
            len(state.findings),
        )
        _print_report(state.run_id)
    _print_failed(list(dict.fromkeys(x for s in states for x in s.failed_sources())))
    _print_skipped(list(dict.fromkeys(x for s in states for x in s.skipped_sources())))
    if len(states) < len(targets):
        sys.exit(f"{len(targets) - len(states)} of {len(targets)} scans failed")


def run(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    given = {k: getattr(args, k) for k in ScanRequest.model_fields}
    if args.targets_file:
        if any(given.values()):
            parser.error("--targets-file cannot be combined with one target")
        _run_batch(args)
        return

    try:
        request = ScanRequest.model_validate(given)
    except ValidationError as e:
        parser.error(problems(e))

    logger.info("Starting OSINT pipeline")
    for c in request.identifiers():
        logger.info("  input: %s", c.type)

    result = runner.run_scan(
        request, Authorization(operator=args.authorized_by, reason=args.reason)
    )
    logger.info("Pipeline complete (scan_id=%s)", result.scan_id)
    _print_report(result.scan_id)
    _print_failed(result.failed_sources)
    _print_skipped(result.skipped_sources)
