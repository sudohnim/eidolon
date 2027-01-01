"""From the folder of a person to the first state of a scan."""

from __future__ import annotations

import logging
from typing import Any

from eidolon.core.authorization import Authorization
from eidolon.core.findings import Confidence
from eidolon.core.logging import keep_private
from eidolon.core.people import Person
from eidolon.core.state import InputClassification, ScanState, Selector

logger = logging.getLogger(__name__)


def said(person: Person) -> dict[str, Any]:
    """The fields of a state that have what the user said."""
    details = person.details
    return {
        **{x: getattr(person, x) for x in ("mine", "not_mine", "hide", "start_from")},
        "classifications": [
            *details.identifiers(),
            *(InputClassification(type="org", value=x) for x in person.orgs),
        ],
        "known": details.known,
        "location_city": details.city or None,
        "location_state": details.state or None,
        "location_zip": details.zip or None,
    }


def intake(person: Person, authorization: Authorization | None = None) -> ScanState:
    given = said(person)
    # what the user gave is the target; what the scan derives starts unverified
    selectors = [
        Selector(kind=c.type, value=c.value, confidence=Confidence.CONFIRMED)
        for c in given["classifications"]
    ]
    logger.info("intake: %d identifiers", len(person.details.identifiers()))
    keep_private(*(s.value for s in selectors if s.kind != "org"))
    return ScanState(
        **given, person=person.id, authorization=authorization, selectors=selectors
    )
