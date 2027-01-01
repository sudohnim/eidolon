"""From the folder of a person to the first state of a scan."""

from __future__ import annotations

import logging

from eidolon.core.authorization import Authorization
from eidolon.core.findings import Confidence
from eidolon.core.logging import keep_private
from eidolon.core.people import Person
from eidolon.core.state import InputClassification, ScanState, Selector

logger = logging.getLogger(__name__)


def intake(person: Person, authorization: Authorization | None = None) -> ScanState:
    given = person.details.identifiers()
    logger.info("intake: %d identifiers", len(given))
    # what the user gave is the target; what the scan derives starts unverified
    given += [InputClassification(type="org", value=x) for x in person.orgs]
    selectors = [
        Selector(kind=c.type, value=c.value, confidence=Confidence.CONFIRMED)
        for c in given
    ]
    keep_private(*(s.value for s in selectors if s.kind != "org"))
    said = person.model_dump(include={"mine", "not_mine", "hide", "start_from"})
    return ScanState(
        **said,
        person=person.id,
        authorization=authorization,
        classifications=given,
        selectors=selectors,
        known=person.known,
        location_city=person.details.city,
        location_state=person.details.state,
        location_zip=person.details.zip_code,
    )
