"""Correlation planning and execution nodes."""

import ipaddress
import logging
import re
from concurrent.futures import wait

from pydantic import BaseModel

from eidolon import config
from eidolon.analysis.digest import _build_analysis_digest
from eidolon.analysis.facts import confirmed_usernames
from eidolon.analysis.narrative import _ask_llm
from eidolon.analysis.normalize import _clean_handles
from eidolon.analysis.prompts import CORRELATION_PROMPT
from eidolon.config import is_test_mode
from eidolon.core.findings import (
    Account,
    Confidence,
    Credential,
    Finding,
    merge_findings,
)
from eidolon.core.registry import REGISTRY, SourceSpec
from eidolon.core.state import (
    CorrelationRun,
    InputClassification,
    ScanState,
    Selector,
    SourceResult,
)
from eidolon.pipeline.collect import _apply_selector_confidence
from eidolon.sources.base import collect
from eidolon.utils import daemon_future

logger = logging.getLogger(__name__)


def _covered(state: ScanState) -> set[tuple[str, str]]:
    """The (type, value) pairs the scan already searched on."""
    return {(c.type, c.value.lower()) for c in state.classifications} | {
        (s.kind, s.value.lower()) for s in state.selectors
    }


def _mailbox(email: str) -> str:
    """The mailbox behind an address: no +tag, and no dots for Gmail."""
    local, _, domain = email.lower().partition("@")
    local = local.split("+")[0]
    if domain in ("gmail.com", "googlemail.com"):
        local = local.replace(".", "")
    return f"{local}@{domain}"


def _is_grounded(pivot: object, digest: str) -> bool:
    """Whether an LLM pivot is well formed and its value is in the digest."""
    if not isinstance(pivot, dict):
        return False
    ptype, pvalue = pivot.get("type"), pivot.get("value")
    return isinstance(ptype, str) and isinstance(pvalue, str) and pvalue in digest


def _extract_deterministic_pivots(state: ScanState) -> list[dict]:
    """Aliases, usernames and phones in the leaked records and the confirmed
    profiles of the target. At most three of each type and five in total."""
    mailboxes = {_mailbox(c.value) for c in state.classifications if c.type == "email"}
    found: dict[str, list[str]] = {"email": [], "username": [], "phone": []}
    for c in state.findings_of(Credential):
        if _mailbox(c.email) in mailboxes:
            found["email"].append(c.email)
            found["username"] += _clean_handles([c.username])
            found["phone"].append(c.phone)
    found["username"] += _clean_handles(confirmed_usernames(state))
    found["email"] += [
        f.title
        for f in state.generic_findings("footprint_element")
        if f.payload.get("element_type") == "EMAILADDR"
        and f.confidence == Confidence.CONFIRMED
    ]
    for account in state.findings_of(Account):
        if account.confidence == Confidence.CONFIRMED:
            for key, value in (account.payload.get("profile") or {}).items():
                if re.fullmatch(r"[^@\s]+@[^@\s]+\.\w+", str(value)):
                    if "noreply" not in value:
                        found["email"].append(value)
                elif re.search(r"github|twitter|instagram", key):
                    handle = str(value).rstrip("/").rpartition("/")[2].lstrip("@")
                    found["username"] += _clean_handles([handle])
    reasons = {
        "email": "Email alias in a breach record, or email of a confirmed account",
        "username": "Username on a leaked record or a confirmed profile",
        "phone": "Phone number in a breach record of this mailbox",
    }
    seen = _covered(state)
    pivots: list[dict] = []
    for ptype, values in found.items():
        fresh = []
        for value in values:
            key = (ptype, value.lower())
            if key not in seen and _valid_pivot_value(ptype, value):
                seen.add(key)
                fresh.append(value)
        pivots += [
            {
                "type": ptype,
                "value": value,
                "source": "findings",
                "reason": reasons[ptype],
            }
            for value in fresh[:3]
        ]
    return pivots[:5]


def correlation_planner_node(state: ScanState) -> ScanState:
    """Plan correlation pivots using LLM + deterministic extraction."""
    det = _extract_deterministic_pivots(state)
    if not det and not is_test_mode():
        logger.info("correlation: no deterministic pivots, skipping LLM")
        return state.model_copy(update={"correlation_plan": []})

    digest = _build_analysis_digest(state)
    prompt = CORRELATION_PROMPT + "\n" + digest

    if is_test_mode():
        # Return a fixture plan for tests
        plan = [
            {
                "tool": "maigret",
                "input_type": "username",
                "input_value": "testuser",
                "rationale": "Test pivot",
            }
        ]
    else:
        proposed = _ask_llm(prompt).get("pivots")
        if not isinstance(proposed, list):
            proposed = []
        plan = (det + [p for p in proposed if _is_grounded(p, digest)])[:5]

    logger.info("correlation: planned %d pivots", len(plan))
    return state.model_copy(update={"correlation_plan": plan})


def _valid_pivot_value(ptype: str, pvalue: str) -> bool:
    """Validate a pivot value by type.

    HARDEN.2 — a pivot must be a *real* attackable value, not private
    infrastructure or a placeholder phone.
    """
    if not pvalue:
        return False
    if ptype == "ip":
        try:
            ip = ipaddress.ip_address(pvalue)
        except ValueError:
            return False
        # only globally routable addresses are worth pivoting on; RFC1918,
        # loopback, link-local, multicast, documentation + unspecified all slip
        # through ipaddress's validity check but are noise or the wrong target
        return bool(ip.is_global)
    if ptype == "email":
        return "@" in pvalue and "." in pvalue.split("@")[-1]
    if ptype in ("username", "name"):
        return len(pvalue) >= 3
    if ptype == "phone":
        # Require at least 7 digits (like the normalize_phone function)
        digits = re.sub(r"\D", "", pvalue)
        if len(digits) < 7:
            return False
        if len(set(digits)) == 1:
            return False  # 0000000, 1111111 — placeholder
        # sequential runs like 0123456 / 9876543 — placeholder
        fwd = "01234567890123456789"
        rev = "98765432109876543210"
        if digits in fwd or digits in rev:
            return False
        return True
    return False


def correlation_execute_node(state: ScanState) -> ScanState:
    """Search again on each pivot, with every source that takes its type."""
    covered = _covered(state)
    selectors: list[Selector] = []
    calls: list[tuple[InputClassification, SourceSpec, BaseModel]] = []
    trusted = {(p["type"], p["value"]) for p in _extract_deterministic_pivots(state)}
    for pivot in state.correlation_plan or []:
        ptype, value = pivot.get("type"), pivot.get("value")
        if not _valid_pivot_value(ptype, value) or (ptype, value.lower()) in covered:
            continue
        covered.add((ptype, value.lower()))
        known = (ptype, value) in trusted
        selectors.append(
            Selector(
                kind=ptype,
                value=value,
                origin="derived",
                derivation="leaked record or profile" if known else "LLM suggestion",
                confidence=Confidence.PROBABLE if known else Confidence.UNVERIFIED,
            )
        )
        target = InputClassification(type=ptype, value=value, raw=value)
        pivot_state = state.model_copy(
            update={"classifications": [target], "findings": [], "results": {}}
        )
        for spec in REGISTRY:
            if ptype in spec.input_kinds and spec.input_for:
                inp = spec.input_for(pivot_state)
                if inp is not None:
                    calls.append((target, spec, inp))
    if not calls:
        return state

    futures = {daemon_future(collect, c[1].factory(), c[2]): c for c in calls}
    wait(futures, timeout=float(config.get("PER_TOOL_TIMEOUT_S") or 120))
    runs: list[CorrelationRun] = []
    new_findings: list[Finding] = []
    for future, (target, spec, _) in futures.items():
        sr = future.result() if future.done() else SourceResult(status="error")
        new_findings.extend(sr.findings)
        runs.append(
            CorrelationRun(
                pivot_type=target.type,
                value=target.value,
                source=spec.name,
                status=sr.status,
                summary=f"{len(sr.findings)} findings",
            )
        )

    logger.info(
        "correlation: %d pivots, %d findings", len(selectors), len(new_findings)
    )
    state = state.model_copy(update={"selectors": [*state.selectors, *selectors]})
    new_findings, derived = _apply_selector_confidence(state, new_findings)
    return state.model_copy(
        update={
            "findings": merge_findings(state.findings or [], new_findings),
            "correlation_runs": [*state.correlation_runs, *runs],
            "selectors": [*state.selectors, *derived],
        }
    )
