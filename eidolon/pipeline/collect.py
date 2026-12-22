"""Source collection nodes and wave execution.

Waves run their members concurrently (REGISTRY's ``wave`` is the concurrency
group). The wave runner enforces a per-tool soft timeout (RESILIENCE.1): a
wedged tool stops blocking the wave after ``PER_TOOL_TIMEOUT_S`` and its slot
gets a visible error result. A node that raises (RESILIENCE.2) writes an error
result into its slots instead of leaving them absent.
"""

import ipaddress
import logging
import re
import socket
from concurrent.futures import Future, TimeoutError, as_completed
from typing import Any, Callable, cast

from eidolon import config
from eidolon.core.egress import resolve_policy
from eidolon.core.findings import Confidence, Finding, confidence_rank, merge_findings
from eidolon.core.registry import REGISTRY, SourceSpec, waves
from eidolon.core.state import ScanState, Selector, SourceResult
from eidolon.sources.base import collect
from eidolon.sources.shodan import Shodan, ShodanInput
from eidolon.utils import daemon_future

logger = logging.getLogger(__name__)


def _apply_source(state: ScanState, sr: SourceResult) -> dict:
    """Merge a SourceResult into ScanState updates."""
    findings = state.findings or []
    results = dict(state.results or {})
    if sr.status == "ok" and sr.findings:
        findings = merge_findings(findings, sr.findings)
    results[sr.name] = sr
    return {"findings": findings, "results": results}


def _domain_ips(state: ScanState) -> dict[str, list[str]]:
    """Public IP -> domains, for active domains registered by the target."""
    # DNS goes around the proxy, so a proxied scan does not resolve names
    if config.is_test_mode() or resolve_policy("shodan").proxy:
        return {}
    out: dict[str, list[str]] = {}
    domains = [
        str(f.payload.get("domain"))
        for f in state.generic_findings("registered_domain")
        if f.payload.get("active")
    ]
    for domain in domains[:5]:
        try:
            ip = socket.gethostbyname(domain)
        except (OSError, UnicodeError):
            continue
        if ipaddress.ip_address(ip).is_global:
            out.setdefault(ip, []).append(domain)
    return out


def shodan_node(state: ScanState) -> ScanState:
    """Shodan is a node override: it aggregates multiple IP collects."""
    from eidolon.core.findings import ExposedHost

    ips = _domain_ips(state)
    if not ips:
        return state

    all_findings: list = []
    all_results: dict[str, SourceResult] = {}

    for ip, domains in ips.items():
        sr = collect(Shodan(), ShodanInput(ip=ip))
        hosts: list[Any] = sr.findings
        for host in hosts:
            host.title = f"{host.title} ({', '.join(domains)})"
        if sr.status == "ok":
            logger.info("shodan %s: OK — %s", ip, sr.summary)
        else:
            logger.error("shodan %s: FAILED — %s", ip, sr.detail)
        all_results[f"shodan_{ip}"] = sr
        all_findings.extend(sr.findings)

    # Deduplicate ExposedHost findings by IP (dedup_key is host:<ip>)
    merged = merge_findings(state.findings or [], all_findings)
    merged_ips: dict[str, object] = {}
    other: list = []
    for f in merged:
        if isinstance(f, ExposedHost):
            merged_ips[f.dedup_key] = f
        else:
            other.append(f)
    final_findings = other + list(merged_ips.values())

    return state.model_copy(
        update={
            "findings": final_findings,
            "results": {**state.results, **all_results},
        }
    )


SOURCE_NODE_OVERRIDES: dict[str, Callable[[ScanState], ScanState]] = {
    "shodan": shodan_node,
}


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


def _source_node(spec: SourceSpec) -> Callable[[ScanState], ScanState]:
    override = SOURCE_NODE_OVERRIDES.get(spec.name)
    return override if override is not None else _default_source_node(spec)


def _node_slots(node: Callable[[ScanState], ScanState], state: ScanState) -> list[str]:
    """The result slots a node may write, from its ``slots`` provider."""
    provider = getattr(node, "slots", None)
    if callable(provider):
        return cast("Callable[[ScanState], list[str]]", provider)(state)
    return []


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
        if sel.kind == "phone" and re.sub(r"\D", "", value)[-10:] in digits:
            return Confidence.CONFIRMED
        if sel.kind == "name" and re.search(rf"\b{re.escape(value)}\b", text):
            best = Confidence.PROBABLE
    return best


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
        capped = min(f.confidence, sel.confidence, key=confidence_rank)
        proof = _identity_proof(f, inputs)
        f.confidence = max(capped, proof or capped, key=confidence_rank)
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

    futures: dict[Future, list[str]] = {
        daemon_future(_guarded, node, base_state): slots for node, slots in node_slots
    }
    done: set[Future] = set()
    try:
        for fut in as_completed(futures, timeout=per_tool_timeout_s):
            done.add(fut)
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
        node = _source_node(spec)
        slots = _node_slots(node, state) or [spec.name]
        node_slots.append((node, slots))
    timeout_s = float(config.get("PER_TOOL_TIMEOUT_S") or 120)
    return _run_concurrent(state, node_slots, per_tool_timeout_s=timeout_s)
