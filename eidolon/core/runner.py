"""Run a scan and give its short result.

The CLI and the MCP server call these functions, and no other part of the scan.
"""

from __future__ import annotations

import logging
import uuid
from typing import Any

from pydantic import BaseModel

from eidolon.core import repository, subjects
from eidolon.core.assets import new_assets
from eidolon.core.authorization import Authorization
from eidolon.core.findings import HostIssue, Severity, StaffLeak, Vulnerability
from eidolon.core.request import ScanRequest, normalize_domain, normalize_fact
from eidolon.core.scope import Scope
from eidolon.core.state import ScanState

logger = logging.getLogger(__name__)


class ScanResult(BaseModel):
    scan_id: str
    identifier: str
    risk_score: int | None = None
    risk_level: str | None = None
    summary: str = ""
    top_risks: list[str] = []
    #: company scan: the assets and the serious risks that the last scan did not have
    alerts: list[str] = []
    skipped_sources: list[str] = []
    failed_sources: list[str] = []
    #: the JSON file of the scan
    path: str = ""


def scan_person(
    request: ScanRequest,
    authorization: Authorization | None = None,
    run_id: str | None = None,
) -> ScanState:
    """Scan a person, and wait until the scan is finished.

    A call from code can leave out the authorization: the audit log then says
    "unattested".
    """
    from eidolon.core.authorization import record_authorization
    from eidolon.pipeline.intake import intake
    from eidolon.pipeline.steps import run_steps

    auth = authorization or Authorization.unattested()
    if not auth.is_attested:
        logger.warning("scan without an authorization, recorded as 'unattested'")
    run_id = run_id or uuid.uuid4().hex[:8]
    record_authorization(auth, scan_id=run_id, target=request.label)
    return run_steps(intake(request, run_id, auth))


def run_scan(
    request: ScanRequest,
    authorization: Authorization | None = None,
    run_id: str | None = None,
) -> ScanResult:
    return result_of(scan_person(request, authorization, run_id))


def verify_scan(
    scan_id: str,
    run_id: str | None = None,
    authorization: Authorization | None = None,
) -> ScanResult:
    """Scan the same person again, to prove which paths are closed."""
    state = repository.load(scan_id)
    if not state.hide:
        raise ValueError("this scan has no private facts: scan again with --hide")
    return run_scan(ScanRequest.of(state), authorization or state.authorization, run_id)


def decide(state: ScanState, mine: list[str], not_mine: list[str]) -> ScanState:
    """Apply the decisions of the user to a finished scan, with no new search."""
    from eidolon.analysis.summary import analysis_node
    from eidolon.analysis.threat import mitre_node
    from eidolon.pipeline.decisions import decision_node
    from eidolon.pipeline.matching import match_node

    with subjects.edit(state) as subject:
        subject.add(subjects.Subject(mine=mine, not_mine=not_mine))
    said = {"mine": subject.mine, "not_mine": subject.not_mine}
    state = state.model_copy(update=said)
    state = match_node(decision_node(state))
    return replan(analysis_node(mitre_node(state)))


def mark_action(state: ScanState, action_id: str, status: str) -> ScanState:
    """Record that the user did or refused a change, and plan again."""
    from eidolon.pipeline.closing import mark

    if status not in ("open", "done", "skipped"):
        raise ValueError("status must be open, done or skipped")
    if action_id not in {a.id for a in state.actions}:
        raise ValueError(f"no change {action_id!r} in this plan")
    actions = [mark(a, status) if a.id == action_id else a for a in state.actions]
    with subjects.edit(state) as subject:
        subject.add(subjects.Subject(actions=[a for a in actions if a.id == action_id]))
    return replan(state.model_copy(update={"actions": actions}))


def replan(state: ScanState) -> ScanState:
    """Plan again from the same results, and write the report again."""
    from eidolon.pipeline.closing import close

    state = close(state, state.paths, state.actions, scanned=False)
    repository.save(state)
    return state


def run_scope_scan(
    scope: Scope, authorization: Authorization, run_id: str | None = None
) -> ScanResult:
    """Look up the hosts of a scope file. Raises ValueError on a bad scope."""
    from eidolon.core.authorization import record_authorization
    from eidolon.pipeline.hosts import scan_hosts

    run_id = run_id or uuid.uuid4().hex[:8]
    active = f" (active: {', '.join(scope.active)})" if scope.active else ""
    target = f"{scope.name}: {', '.join(scope.hosts)}{active}"
    record_authorization(authorization, scan_id=run_id, target=target)
    return result_of(scan_hosts(scope, authorization, run_id))


def run_company_scan(
    company: str,
    domains: list[str],
    not_mine: list[str] | None = None,
    *,
    authorization: Authorization,
    scope: Scope | None = None,
    run_id: str | None = None,
) -> ScanResult:
    """Find what a company has online. Raises ValueError on a bad input."""
    from eidolon.core.authorization import record_authorization
    from eidolon.pipeline.company import scan_company

    company = normalize_fact(company)
    domains = list(dict.fromkeys(map(normalize_domain, domains)))
    if not domains:
        raise ValueError("a company scan needs at least one domain")
    rejected = [normalize_domain(d) for d in not_mine or []]
    run_id = run_id or uuid.uuid4().hex[:8]
    target = f"{company}: {', '.join(domains)}"
    if scope and scope.active:
        target += f" (active: {', '.join(scope.active)} on {', '.join(scope.hosts)})"
    if scope and scope.staff:
        target += f" (staff: {', '.join(scope.staff)})"
    record_authorization(authorization, scan_id=run_id, target=target)
    return result_of(
        scan_company(company, domains, rejected, authorization, run_id, scope)
    )


def _alerts(state: ScanState) -> list[str]:
    if not (state.assets and state.diff and state.diff.compared):
        return []
    findings: list[Any] = state.findings
    new = [f for f in findings if f.first_seen == f.last_seen]
    risks = [
        f"New risk: {f.title} ({f.ip})"
        for f in new
        if isinstance(f, HostIssue) and f.severity in (Severity.CRITICAL, Severity.HIGH)
    ]
    if staff := sorted({f.login for f in new if isinstance(f, StaffLeak)}):
        risks.append(f"New leaked data of the staff: {', '.join(staff)}")
    # an old product has 100 CVEs, so only those that attackers use make an alert
    flaws: dict[str, list[str]] = {}
    for f in new:
        if isinstance(f, Vulnerability) and f.exploited:
            place = f"{f.product or 'a product'} on {', '.join(f.hosts)}"
            flaws.setdefault(place, []).append(f.cve_id)
    risks += [
        f"New risk: attackers use a flaw in {place} ({', '.join(cves)})"
        for place, cves in flaws.items()
    ]
    return risks + [f"New {a.kind}: {a.value}" for a in new_assets(state.assets)]


def result_of(scan_state: ScanState) -> ScanResult:
    """The headline result of a finished scan."""

    analysis = scan_state.analysis_result or {}
    return ScanResult(
        scan_id=scan_state.run_id,
        identifier=_identifier(scan_state),
        risk_score=analysis.get("overall_risk_score"),
        risk_level=analysis.get("overall_risk_level"),
        summary=analysis.get("identity_summary", ""),
        top_risks=analysis.get("top_risks") or [],
        alerts=_alerts(scan_state),
        skipped_sources=scan_state.skipped_sources(),
        failed_sources=scan_state.failed_sources(),
        path=str(repository.scan_path(scan_state.run_id) or ""),
    )


def _identifier(state: ScanState) -> str:
    primary = state.classifications[0] if state.classifications else None
    return primary.value if primary else "unknown"
