"""Apply what the user said about a result: it is theirs, or it is not.

A later scan of the same target takes over the earlier decisions.
"""

from __future__ import annotations

import logging
import re
from urllib.parse import urlsplit

from eidolon.core.findings import (
    Account,
    Confidence,
    Finding,
    PersonRecord,
    Provenance,
    Severity,
)
from eidolon.core.state import ScanState

logger = logging.getLogger(__name__)


def _key(text: str) -> str:
    """The comparable form of a profile link or an address."""
    text = text.strip().lower()
    link = re.sub(r"^https?://(www\.)?", "", text)
    if link != text:
        return link.rstrip("/")
    return " ".join(re.findall(r"[a-z0-9]+", text))


def key_of(finding: Finding) -> str:
    if isinstance(finding, Account):
        return _key(finding.url)
    return _key(finding.address) if isinstance(finding, PersonRecord) else ""


def rejected(state: ScanState, finding: Finding) -> bool:
    key = key_of(finding)
    return bool(key) and key in {_key(x) for x in state.not_mine}


def _handle(url: str) -> str:
    last = urlsplit(url).path.rstrip("/").rpartition("/")[2].lstrip("@")
    return last if re.fullmatch(r"[\w-]{3,40}", last) else ""


def earlier_decisions(state: ScanState) -> tuple[list[str], list[str]]:
    """The decisions in the newest earlier scan of the same person and place."""
    from eidolon.core import repository

    def place(value: object) -> str:
        return str(value or "").lower()

    target = state.classifications[0].value if state.classifications else ""
    for ref in repository.list_scans():
        if ref.identifier != target or ref.scan_id == state.run_id:
            continue
        old = repository.load_scan_state(ref.scan_id)
        # a namesake in another city is another person
        if all(
            place(old.get(f)) == place(getattr(state, f))
            for f in ("location_city", "location_state", "location_zip")
        ):
            return old.get("mine") or [], old.get("not_mine") or []
    return [], []


def merge_decisions(
    state: ScanState, mine: list[str], not_mine: list[str]
) -> ScanState:
    """Add earlier decisions, where this scan does not say the opposite."""
    said = {_key(x) for x in (*state.mine, *state.not_mine)}
    return state.model_copy(
        update={
            "mine": state.mine + [x for x in mine if _key(x) not in said],
            "not_mine": state.not_mine + [x for x in not_mine if _key(x) not in said],
        }
    )


def _own(finding: Finding) -> Finding:
    update: dict = {"confidence": Confidence.CONFIRMED}
    if isinstance(finding, Account):
        profile = dict(finding.payload.get("profile") or {})
        if handle := _handle(finding.url):
            profile.setdefault("username", handle)
        update["payload"] = {**finding.payload, "profile": profile}
    return finding.model_copy(update=update)


def decision_node(state: ScanState) -> ScanState:
    if not state.mine and not state.not_mine:
        return state
    mine = {_key(x): x for x in state.mine}
    kept = [f for f in state.findings if not rejected(state, f)]
    findings = [_own(f) if key_of(f) in mine else f for f in kept]
    for key in mine.keys() - {key_of(f) for f in findings}:
        url = mine[key]
        if not url.startswith("https://"):
            logger.warning("decisions: no result has one of the addresses given")
            continue
        site = (urlsplit(url).hostname or "").removeprefix("www.")
        account = Account(
            dedup_key=f"account:{key}",
            title=site,
            platform=site,
            url=url,
            severity=Severity.LOW,
            provenance=Provenance(source="user"),
        )
        findings.append(_own(account))
    logger.info(
        "decisions: %d results removed, %d marked as the target's",
        len(state.findings) - len(kept),
        len(mine),
    )
    return state.model_copy(update={"findings": findings})
