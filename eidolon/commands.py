"""What the program does with its options. ``main`` loads it after ``--help``."""

from __future__ import annotations

import argparse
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


def run(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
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
