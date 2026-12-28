"""Run a scan and give its short result.

The CLI and the MCP server call these functions, and no other part of the scan.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Collection
from typing import Any

from pydantic import BaseModel

from eidolon.core import repository, subjects
from eidolon.core.assets import new_assets
from eidolon.core.authorization import Authorization
from eidolon.core.findings import HostIssue, Severity, StaffLeak, Vulnerability
from eidolon.core.pages import SeenPage, with_pages
from eidolon.core.request import ScanRequest, normalize_domain, normalize_fact
from eidolon.core.scope import Scope
from eidolon.core.state import InputClassification, ScanState

logger = logging.getLogger(__name__)


class ScanResult(BaseModel):
    scan_id: str
    identifier: str
    risk_score: int | None = None
    risk_level: str | None = None
    #: the data is not real
    warning: str = ""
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
    scan_id: str, authorization: Authorization, run_id: str | None = None
) -> ScanResult:
    """Scan the same person again, to prove which leaks are closed."""
    state = plan_of(scan_id)
    return run_scan(ScanRequest.of(state), authorization, run_id)


def decide(state: ScanState, mine: list[str], not_mine: list[str]) -> ScanState:
    """Apply the decisions of the user to a finished scan, with no new search."""
    from eidolon.pipeline.steps import judge_again

    if ids := {x.id for x in state.leaks} & {*mine, *not_mine}:
        raise ValueError(f"{ids.pop()} is a leak: give its values, not its id")
    with subjects.edit(state) as subject:
        subject.add(subjects.Subject(mine=mine, not_mine=not_mine))
    said = {"mine": subject.mine, "not_mine": subject.not_mine}
    return replan(judge_again(state.model_copy(update=said)))


def answer(state: ScanState, leak_ids: list[str], status: str) -> ScanState:
    """Record that the user did a change, does not want it, or opens it again."""
    if wrong := set(leak_ids) - {x.id for x in state.leaks}:
        raise ValueError(f"no leak {', '.join(sorted(wrong))} in this scan")
    for leak in state.leaks:
        if leak.id in leak_ids and leak.status in ("undecided", "closed"):
            raise ValueError(
                f"{leak.id} is {leak.status}. An undecided leak takes only mine or "
                "not_mine"
            )
    leaks = [x.answered(status) if x.id in leak_ids else x for x in state.leaks]
    said = [x for x in leaks if x.id in leak_ids]
    with subjects.edit(state) as subject:
        subject.add(subjects.Subject(leaks=said))
    return replan(state.model_copy(update={"leaks": leaks}))


def plan_of(scan_id: str) -> ScanState:
    """A finished personal scan with its list of leaks."""
    state = repository.load(scan_id)
    if not is_personal(state.classifications):
        raise ValueError("this is not a scan of a person: read its report")
    # a scan of an older version has no list
    return state if state.leaks else replan(state)


def is_personal(given: list[InputClassification]) -> bool:
    return not {c.type for c in given} & {"scope", "company"}


def add_page(state: ScanState, page: SeenPage, from_user: bool) -> ScanState:
    """Record what a page showed in the browser. Raises ValueError for a page of an
    unknown site, unless the user gave the link."""
    from eidolon.pipeline.steps import judge_again

    if not (page.site or from_user):
        raise ValueError(
            "this site is not in the list of people-search sites: ask the user for "
            "the link of the page"
        )
    if not (page.gone or page.name):
        raise ValueError("give the name that the page shows, or say that it is gone")
    with subjects.edit(state) as subject:
        subject.add(subjects.Subject(pages=[page]))
    state, looked = with_pages(state, [page])
    return replan(judge_again(state), looked)


def replan(state: ScanState, looked: Collection[str] = ()) -> ScanState:
    """Make the list again, and save it. ``looked`` has the results that the user
    looked at now."""
    from eidolon.pipeline.closing import close

    state = close(state, state.paths, state.leaks, scanned=False, looked=looked)
    repository.save(state)
    with subjects.edit(state) as subject:
        if state.run_id == max(
            subject.scans, key=lambda x: subject.scans[x], default=""
        ):
            subject.leaks = state.leaks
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

    analysis = scan_state.analysis_result
    return ScanResult(
        scan_id=scan_state.run_id,
        identifier=_identifier(scan_state),
        risk_score=analysis.overall_risk_score,
        risk_level=analysis.overall_risk_level or None,
        warning=scan_state.warning,
        summary=analysis.identity_summary,
        top_risks=analysis.top_risks,
        alerts=_alerts(scan_state),
        skipped_sources=scan_state.skipped_sources(),
        failed_sources=scan_state.failed_sources(),
        path=str(repository.scan_path(scan_state.run_id) or ""),
    )


def _identifier(state: ScanState) -> str:
    primary = state.classifications[0] if state.classifications else None
    return primary.value if primary else "unknown"
