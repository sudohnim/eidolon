"""What the program does with its options. ``main`` loads it after ``--help``."""

from __future__ import annotations

import argparse
import sys

from pydantic import ValidationError

from eidolon import fix
from eidolon.app import runner
from eidolon.core import people
from eidolon.core.logging import configure_logging, get_logger
from eidolon.core.request import ScanRequest, problems

configure_logging()
logger = get_logger(__name__)


def _known(request: ScanRequest) -> str:
    """The id of this person. It asks one time who a new person is."""
    return people.remember(request, fix.consent(people.met(request))).id


def run(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    given = {k: v for k, v in vars(args).items() if k in ScanRequest.model_fields}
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
    fix.print_end(state)
