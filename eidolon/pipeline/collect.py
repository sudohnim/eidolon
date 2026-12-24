"""Source collection nodes and wave execution.

Waves run their members concurrently (REGISTRY's ``wave`` is the concurrency
group). The wave runner enforces a per-tool soft timeout (RESILIENCE.1): a
wedged tool stops blocking the wave after ``PER_TOOL_TIMEOUT_S`` and its slot
gets a visible error result. A node that raises (RESILIENCE.2) writes an error
result into its slots instead of leaving them absent.
"""

import hashlib
import logging
import re
from concurrent.futures import Future, TimeoutError, as_completed
from typing import Callable, cast

from eidolon import config
from eidolon.core import progress
from eidolon.core.findings import Confidence, Finding, confidence_rank, merge_findings
from eidolon.core.registry import REGISTRY, SourceSpec, waves
from eidolon.core.state import ScanState, Selector, SourceResult
from eidolon.sources.base import collect
from eidolon.sources.broker_scan import _STATE_ABBREVS, state_to_abbrev
from eidolon.sources.ny_corporations import _words
from eidolon.utils import daemon_future, given_names

logger = logging.getLogger(__name__)


def _apply_source(state: ScanState, sr: SourceResult) -> dict:
    """Merge a SourceResult into ScanState updates."""
    findings = state.findings or []
    results = dict(state.results or {})
    if sr.status == "ok" and sr.findings:
        findings = merge_findings(findings, sr.findings)
    results[sr.name] = sr
    return {"findings": findings, "results": results}


def _default_source_node(spec: SourceSpec) -> Callable[[ScanState], ScanState]:
    """The generic per-source node: build input from state, collect, apply.

    The returned node exposes a ``slots`` callable so the wave runner knows
    which result slot to write a synthetic error into on timeout/exception.
    """

    def node(state: ScanState) -> ScanState:
        if spec.input_for is None:
            return state
        inp = spec.input_for(state)
        if inp is None:
            return state
        sr = collect(spec.factory(), inp)
        if sr.status == "ok":
            logger.info("%s: OK — %s", spec.name, sr.summary)
        elif sr.status == "skipped":
            logger.warning("%s: SKIPPED - %s", spec.name, sr.detail)
        else:
            logger.error("%s: FAILED — %s", spec.name, sr.detail)
        return state.model_copy(update=_apply_source(state, sr))

    node.__name__ = f"{spec.name}_node"
    node.slots = lambda _state: [spec.name]  # type: ignore[attr-defined]
    return node


def _node_slots(node: Callable[[ScanState], ScanState], state: ScanState) -> list[str]:
    """The result slots a node may write, from its ``slots`` provider."""
    provider = getattr(node, "slots", None)
    if callable(provider):
        return cast("Callable[[ScanState], list[str]]", provider)(state)
    return []


#: values of a country field that do not place a person outside the US
_NOT_ABROAD = {
    "us",
    "usa",
    "united states",
    "united states of america",
    "none",
    "null",
    "unknown",
}


def _identity_proof(finding: Finding, inputs: list[Selector]) -> Confidence | None:
    """Confidence from a profile that shows the target's own email, phone or
    name. This replaces the cap of a guessed username."""
    profile = finding.payload.get("profile")
    if not profile:
        return None
    text = " ".join(str(v) for v in profile.values()).lower()
    digits = re.sub(r"\D", "", text)
    best = None
    for sel in inputs:
        value = sel.value.lower()
        if sel.kind == "email" and re.search(rf"(?<![\w.+-]){re.escape(value)}", text):
            return Confidence.CONFIRMED
        # some sites show the Gravatar hash of the account's email
        if sel.kind == "email" and hashlib.md5(value.encode()).hexdigest() in text:
            return Confidence.CONFIRMED
        if sel.kind == "phone" and re.sub(r"\D", "", value)[-10:] in digits:
            return Confidence.CONFIRMED
        first, _, rest = value.partition(" ")
        forms = "|".join(map(re.escape, given_names(first)))
        if (
            sel.kind == "name"
            and rest
            and re.search(rf"\b({re.escape(first)}|{forms}) {re.escape(rest)}\b", text)
        ):
            # the scan searched this name, so the same name proves little
            guessed = re.sub(r"\s", "", finding.selector.lower()) == re.sub(
                r"\s", "", value
            )
            best = None if guessed else Confidence.PROBABLE
    return best


def _other_person_sign(profile: dict, name: str, in_us: bool) -> str:
    """What on the profile speaks against the target, or ""."""
    country = str(profile.get("country") or "").strip()
    if in_us and len(country) > 1 and country.lower() not in _NOT_ABROAD:
        return f"country {country}"
    shown, wanted = str(profile.get("fullname") or ""), _words(name)
    words = _words(shown)
    if len(words) < 2 or len(wanted) < 2:
        return ""
    # a nickname with the same last name can be the target
    first, last = wanted[0], wanted[-1]
    if any(w.startswith(first) for w in words) and not {last, last[0]} & set(words):
        return f"name {shown}"
    return ""


def _apply_selector_confidence(
    state: ScanState, findings: list
) -> tuple[list, list[Selector]]:
    """Cap every finding at the confidence of the selector that produced it, and
    register any selector the scan derived along the way.

    Entity resolution's load-bearing rule: a finding cannot be more certain than
    the identifier it was found through. A username guessed from an email
    local-part is a hypothesis, so hits found through it stay UNVERIFIED no
    matter how confidently the source reports them — that is what keeps a
    namesake's accounts out of the target's profile.
    """
    known = {sel.value: sel for sel in state.selectors}
    derived: list[Selector] = []
    inputs = [sel for sel in state.selectors if sel.origin == "input"]
    name = next((sel.value for sel in inputs if sel.kind == "name"), "")
    code = state_to_abbrev(state.location_state or "")
    in_us = code in _STATE_ABBREVS.values()
    lived = {p.strip().lower() for x in state.known.past_places for p in x.split(",")}
    for f in findings:
        if not f.selector:
            continue
        sel = known.get(f.selector)
        if sel is None:
            # first sighting of a selector the scan derived rather than was given
            parent = next(
                (i for i in inputs if f.selector and f.selector in i.value), None
            )
            sel = Selector(
                kind="username" if parent and "@" in parent.value else "other",
                value=f.selector,
                origin="derived",
                derived_from=parent.value if parent else "",
                derivation="email local-part" if parent else "discovered",
                confidence=Confidence.UNVERIFIED,
            )
            known[f.selector] = sel
            derived.append(sel)
        if sel.kind == "username" and sel.confidence in (
            Confidence.CONFIRMED,
            Confidence.PROBABLE,
        ):
            f.confidence = max(f.confidence, Confidence.POSSIBLE, key=confidence_rank)
        capped = min(f.confidence, sel.confidence, key=confidence_rank)
        proof = _identity_proof(f, inputs)
        f.confidence = max(capped, proof or capped, key=confidence_rank)
        profile = dict(f.payload.get("profile") or {})
        if str(profile.get("country") or "").lower() in lived:
            profile.pop("country")
        sign = f.payload.get("other_person") or _other_person_sign(profile, name, in_us)
        # only a guessed username leads to other people
        if sign and confidence_rank(f.confidence) <= confidence_rank(
            Confidence.POSSIBLE
        ):
            f.confidence = Confidence.UNVERIFIED
            f.payload["other_person"] = sign
    return findings, derived


def _run_concurrent(
    base_state: ScanState,
    node_slots: list[tuple[Callable[[ScanState], ScanState], list[str]]],
    *,
    per_tool_timeout_s: float,
) -> ScanState:
    """Run source nodes concurrently, each with a per-tool soft timeout.

    RESILIENCE.1 — a wedged tool (a hung subprocess / black-holed vendor) must
    not stall the whole wave. ``as_completed(futures, timeout=...)`` bounds how
    long the wave waits, and every slot of a tool that didn't finish receives a
    synthetic error result so the failure renders as failed in coverage and the
    report — never as a silent missing hole. The orphan thread cannot be
    killed, so it keeps running until its own hard cap (RESILIENCE.3 client
    timeouts); the wave just stops waiting for it.

    RESILIENCE.2 — a node that raises (the rare node-level raise; ``collect``
    already never raises) writes an error result into its slots instead of
    leaving them absent.
    """
    results = dict(base_state.results or {})
    findings = list(base_state.findings or [])

    def _guarded(
        node: Callable[[ScanState], ScanState], state: ScanState
    ) -> ScanState | SourceResult:
        try:
            return node(state)
        except Exception as exc:
            logger.exception("wave node raised: %s", exc)
            name = getattr(node, "__name__", "source")
            return SourceResult(
                name=name.removesuffix("_node"),
                status="error",
                findings=[],
                detail=f"{name} node raised: {exc}",
            )

    progress.started(base_state.run_id, [s for _, slots in node_slots for s in slots])
    futures: dict[Future, list[str]] = {
        daemon_future(_guarded, node, base_state): slots for node, slots in node_slots
    }
    done: set[Future] = set()
    try:
        for fut in as_completed(futures, timeout=per_tool_timeout_s):
            done.add(fut)
            progress.finished(base_state.run_id, futures[fut])
            outcome = fut.result()
            if isinstance(outcome, SourceResult):  # node raised (RESILIENCE.2)
                results.setdefault(outcome.name, outcome)
                continue
            results.update(dict(outcome.results or {}))
            if outcome.findings:
                findings = merge_findings(findings, outcome.findings)
    except TimeoutError:
        # RESILIENCE.1: every slot of a tool the wave stopped waiting for
        # gets a visible error result, so a timeout never reads as a hole.
        for fut, slots in futures.items():
            if fut in done:
                continue
            for slot in slots:
                if slot not in results:
                    results[slot] = SourceResult(
                        name=slot,
                        status="error",
                        findings=[],
                        detail=f"{slot} timed out after {per_tool_timeout_s:g}s",
                    )

    findings = sorted(findings, key=lambda f: (f.kind, f.dedup_key))
    findings, derived = _apply_selector_confidence(base_state, findings)
    return base_state.model_copy(
        update={
            "findings": findings,
            "results": results,
            "selectors": [*base_state.selectors, *derived],
        }
    )


def wave_scan_node(state: ScanState, wave: int) -> ScanState:
    """Run all sources for a given wave number, concurrently."""
    kinds = {c.type for c in state.classifications}
    first = waves()[0]
    specs = [
        s for s in REGISTRY if wave == (first if s.early_kind in kinds else s.wave)
    ]
    logger.info("wave %d: %d sources", wave, len(specs))
    node_slots: list[tuple[Callable[[ScanState], ScanState], list[str]]] = []
    for spec in specs:
        node = _default_source_node(spec)
        slots = _node_slots(node, state) or [spec.name]
        node_slots.append((node, slots))
    timeout_s = float(config.get("PER_TOOL_TIMEOUT_S") or 120)
    return _run_concurrent(state, node_slots, per_tool_timeout_s=timeout_s)
