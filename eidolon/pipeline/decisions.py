"""Apply what the user said about a result: it is theirs, or it is not.

A later scan of the same target takes over the earlier decisions.
"""

from __future__ import annotations

import logging
import re
from typing import Any
from urllib.parse import urlsplit

from eidolon.analysis.facts import confirmed_usernames
from eidolon.core.findings import (
    Account,
    BrokerExposure,
    BrokerRecord,
    Confidence,
    Finding,
    PersonRecord,
    Provenance,
    Severity,
)
from eidolon.core.state import KnownFacts, ScanState
from eidolon.pipeline.collect import _apply_selector_confidence
from eidolon.pipeline.earlier import earlier_scan

logger = logging.getLogger(__name__)


def _key(text: str) -> str:
    """The comparable form of a profile link, an address or an employer."""
    text = text.strip().lower()
    link = re.sub(r"^https?://(www\.)?", "", text)
    # a person can copy a link without "https://"
    if link != text or re.fullmatch(r"[\w-]+(\.[\w-]+)+/\S+", text):
        return link.rstrip("/")
    return " ".join(re.findall(r"[a-z0-9]+", text))


def key_of(finding: Finding) -> str:
    if isinstance(finding, Account):
        return _key(finding.url)
    if isinstance(finding, PersonRecord):
        return _key(finding.address or finding.employer)
    return ""


def _record_keys(record: BrokerRecord) -> set[str]:
    return {_key(x) for x in (record.url, *record.addresses) if x}


def _decide_people(state: ScanState, page: BrokerExposure) -> BrokerExposure | None:
    """The page with the people who can be the target, or None if there are none."""
    mine, others = ({_key(x) for x in xs} for xs in (state.mine, state.not_mine))
    if own := [r for r in page.records if _record_keys(r) & mine]:
        return page.model_copy(
            update={"records": own, "confidence": Confidence.CONFIRMED}
        )
    left = [r for r in page.records if not _record_keys(r) & others]
    if page.records and not left:
        return None
    return page.model_copy(update={"records": left})


def rejected(state: ScanState, finding: Finding) -> bool:
    if isinstance(finding, BrokerExposure):
        return _decide_people(state, finding) is None
    key = key_of(finding)
    return bool(key) and key in {_key(x) for x in state.not_mine}


def _handle(url: str) -> str:
    last = urlsplit(url).path.rstrip("/").rpartition("/")[2].lstrip("@")
    return last if re.fullmatch(r"[\w-]{3,40}", last) else ""


def earlier_decisions(
    state: ScanState,
) -> tuple[list[str], list[str], KnownFacts]:
    old = earlier_scan(state)
    known = KnownFacts.model_validate(old.get("known") or {})
    return old.get("mine") or [], old.get("not_mine") or [], known


def merge_decisions(
    state: ScanState, mine: list[str], not_mine: list[str], known: KnownFacts
) -> ScanState:
    """Add earlier decisions and facts, where this scan says nothing else."""
    new = {k: v for k, v in state.known.model_dump().items() if v}
    said = {_key(x) for x in (*state.mine, *state.not_mine)}
    return state.model_copy(
        update={
            "known": known.model_copy(update=new),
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


def _trust_usernames(state: ScanState) -> ScanState:
    """A guessed username that a confirmed profile uses is no longer a guess."""
    used = {name.lower() for name in confirmed_usernames(state)}
    selectors = [
        (
            s.model_copy(update={"kind": "username", "confidence": Confidence.PROBABLE})
            if s.origin == "derived"
            and s.confidence == Confidence.UNVERIFIED
            and s.value.lower() in used
            else s
        )
        for s in state.selectors
    ]
    if selectors == state.selectors:
        return state
    state = state.model_copy(update={"selectors": selectors})
    # a confirmed result must not go down to the level of its username
    every: list[Any] = state.findings
    sure = [f for f in every if f.confidence == Confidence.CONFIRMED]
    rest = [f for f in every if f.confidence != Confidence.CONFIRMED]
    rest, _ = _apply_selector_confidence(state, rest)
    return state.model_copy(update={"findings": [*sure, *rest]})


def decision_node(state: ScanState) -> ScanState:
    if not state.mine and not state.not_mine:
        return _trust_usernames(state)
    mine = {_key(x): x for x in state.mine}
    kept = [f for f in state.findings if not rejected(state, f)]
    others = {
        f.dedup_key: f
        for f in (*state.rejected, *(f for f in state.findings if rejected(state, f)))
    }
    findings = [_own(f) if key_of(f) in mine else f for f in kept]
    findings = [
        (_decide_people(state, f) or f) if isinstance(f, BrokerExposure) else f
        for f in findings
    ]
    known = {key_of(f) for f in findings}
    for page in findings:
        if isinstance(page, BrokerExposure):
            known |= {key for r in page.records for key in _record_keys(r)}
    for key in mine.keys() - known:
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
    update = {"findings": findings, "rejected": list(others.values())}
    return _trust_usernames(state.model_copy(update=update))
