"""The programmatic scan core — one function behind every interface.

``run_scan(...)`` validates inputs, runs the LangGraph pipeline, and returns a
small typed ``ScanResult`` (scan_id + headline risk + report paths). The CLI
(``main.py``) and the MCP server both call it; neither rebuilds the graph or
reaches into pipeline internals.

Input normalization lives here (single source of truth) so the CLI and MCP agree
on what a valid email/phone/name is. The argparse layer in ``main.py`` wraps the
``normalize_*`` functions for its own error type.
"""

from __future__ import annotations

import logging
import re
import uuid
from datetime import date
from typing import Any, get_args

from pydantic import BaseModel

from eidolon.core.assets import new_assets
from eidolon.core.authorization import Authorization
from eidolon.core.findings import HostIssue, Severity, StaffLeak, Vulnerability
from eidolon.core.scope import Scope
from eidolon.core.state import HideKind, ScanState

logger = logging.getLogger(__name__)

_EMAIL_RE = re.compile(r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$")


def is_email(value: str) -> bool:
    return bool(_EMAIL_RE.match(value))


def normalize_email(value: str) -> str:
    v = (value or "").strip().lower()
    if not is_email(v):
        raise ValueError(f"invalid email address: {value!r}")
    return v


def normalize_phone(value: str) -> str:
    digits = re.sub(r"[^\d+]", "", (value or "").strip())
    if len(re.sub(r"\D", "", digits)) < 7:
        raise ValueError(f"phone number too short: {value!r}")
    if not digits.startswith("+"):
        digits = f"+1{digits}" if len(digits) == 10 else f"+{digits}"
    return digits


def normalize_name(value: str) -> str:
    v = " ".join((value or "").strip().split())
    v = re.sub(r"[^\w\s\-']", "", v)
    if len(v) < 2:
        raise ValueError(f"name too short: {value!r}")
    return v


def normalize_decision(value: str) -> str:
    """A profile link or an address, as a report shows it."""
    v = (value or "").strip()
    if not v or len(v) > 300 or "\n" in v or "\r" in v:
        raise ValueError(f"invalid profile link or address: {value!r}")
    return v


def normalize_fact(value: str) -> str:
    """An employer, a school or a place."""
    v = " ".join((value or "").split())
    if not 2 <= len(v) <= 100:
        raise ValueError(f"employer, school or place not valid: {value!r}")
    return v


def normalize_middle(value: str) -> str:
    """A middle name, or its first letter."""
    v = re.sub(r"[^\w\s\-']", "", " ".join((value or "").split()))
    if not v:
        raise ValueError(f"middle name not valid: {value!r}")
    return v


def normalize_birth_year(value: int | str) -> int:
    v = str(value).strip()
    if not re.fullmatch(r"(19|20)\d\d", v) or int(v) > date.today().year:
        raise ValueError(f"birth year must have 4 digits: {value!r}")
    return int(v)


def normalize_hide(value: str) -> str:
    """The type of a fact that must stay private."""
    v = (value or "").strip().lower()
    if v not in get_args(HideKind):
        raise ValueError(f"hide must be one of {', '.join(get_args(HideKind))}")
    return v


def normalize_username(value: str) -> str:
    v = (value or "").strip().lstrip("@")
    if not re.fullmatch(r"[\w.\-]{2,64}", v):
        raise ValueError(f"invalid username: {value!r}")
    return v


def normalize_org(value: str) -> str:
    """A domain (also from a URL), or a company name."""
    from eidolon.pipeline.orgs import domain_of

    v = " ".join((value or "").split())
    v = domain_of(v) or re.sub(r"[^\w\s\-'.,&]", "", v).strip()
    if len(v) < 2:
        raise ValueError(f"company or website too short: {value!r}")
    return v


def normalize_city(value: str) -> str:
    v = " ".join((value or "").strip().split())
    v = re.sub(r"[^\w\s\-']", "", v)
    if not v:
        raise ValueError("city cannot be empty")
    return v


def normalize_state(value: str) -> str:
    v = (value or "").strip()
    if not v:
        raise ValueError("state cannot be empty")
    return v


def normalize_zip(value: str) -> str:
    v = re.sub(r"\D", "", (value or "").strip())
    if len(v) not in (5, 9):
        raise ValueError(f"zip code must be 5 or 9 digits: {value!r}")
    return v[:5]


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
    report_json: str | None = None
    report_md: str | None = None
    report_pdf: str | None = None


def build_raw_input(
    *,
    email: str | None = None,
    phone: str | None = None,
    name: str | None = None,
    city: str | None = None,
    state: str | None = None,
    zip_code: str | None = None,
    orgs: list[str] | None = None,
    username: str | None = None,
    mine: list[str] | None = None,
    not_mine: list[str] | None = None,
    employers: list[str] | None = None,
    schools: list[str] | None = None,
    past_places: list[str] | None = None,
    middle_name: str | None = None,
    birth_year: int | str | None = None,
    hide: list[str] | None = None,
    start_from: list[str] | None = None,
) -> str:
    """Normalize inputs into the ``type:value`` line format intake_node parses."""
    parts: list[str] = []
    if email:
        parts.append(f"email:{normalize_email(email)}")
    if phone:
        parts.append(f"phone:{normalize_phone(phone)}")
    if name:
        parts.append(f"name:{normalize_name(name)}")
    if username:
        parts.append(f"username:{normalize_username(username)}")
    if city:
        parts.append(f"city:{normalize_city(city)}")
    if state:
        parts.append(f"state:{normalize_state(state)}")
    if zip_code:
        parts.append(f"zip:{normalize_zip(zip_code)}")
    parts += [f"org:{normalize_org(org)}" for org in orgs or []]
    parts += [f"mine:{normalize_decision(x)}" for x in mine or []]
    parts += [f"not-mine:{normalize_decision(x)}" for x in not_mine or []]
    parts += [f"employer:{normalize_fact(x)}" for x in employers or []]
    parts += [f"school:{normalize_fact(x)}" for x in schools or []]
    parts += [f"past-place:{normalize_fact(x)}" for x in past_places or []]
    if middle_name:
        parts.append(f"middle:{normalize_middle(middle_name)}")
    if birth_year:
        parts.append(f"born:{normalize_birth_year(birth_year)}")
    parts += [f"hide:{normalize_hide(x)}" for x in hide or []]
    kinds = ("email", "phone", "name", "username")
    given = [v for k, _, v in (p.partition(":") for p in parts) if k in kinds]
    typed = [x for x in (email, phone, name, username) if x]
    known = {x.strip().lstrip("@").lower(): v for x, v in zip(typed, given)}
    known |= {v.lower(): v for v in given}
    for fact in start_from or []:
        if not (start := known.get(fact.strip().lstrip("@").lower())):
            raise ValueError(f"the start must be an identifier of the scan: {fact!r}")
        parts.append(f"from:{start}")
    if not any([email, phone, name, username]):
        raise ValueError("at least one of email, phone, name or username is required")
    return "\n".join(parts)


def run_scan(
    *,
    email: str | None = None,
    phone: str | None = None,
    name: str | None = None,
    city: str | None = None,
    state: str | None = None,
    zip_code: str | None = None,
    orgs: list[str] | None = None,
    username: str | None = None,
    mine: list[str] | None = None,
    not_mine: list[str] | None = None,
    employers: list[str] | None = None,
    schools: list[str] | None = None,
    past_places: list[str] | None = None,
    middle_name: str | None = None,
    birth_year: int | str | None = None,
    hide: list[str] | None = None,
    start_from: list[str] | None = None,
    run_id: str | None = None,
    authorization: Authorization | None = None,
) -> ScanResult:
    """Run a full scan and return its headline result + report paths.

    ``run_id`` may be supplied so a caller (e.g. the async MCP job) knows the
    scan_id before the scan finishes; intake reuses it instead of minting one.

    ``authorization`` is the operator's rules-of-engagement attestation. The
    human-facing surfaces (CLI, MCP) require it; when a library/test caller omits
    it the scan is recorded as ``unattested`` with a warning rather than running
    off the books. Either way the attestation is written to the append-only audit
    log before results are produced.

    Blocks until the pipeline finishes (a real scan can take several
    minutes). Artifacts are written by report_node; the
    repository locates them by ``scan_id``.
    """
    raw_input = build_raw_input(
        email=email,
        phone=phone,
        name=name,
        city=city,
        state=state,
        zip_code=zip_code,
        orgs=orgs,
        username=username,
        mine=mine,
        not_mine=not_mine,
        employers=employers,
        schools=schools,
        past_places=past_places,
        middle_name=middle_name,
        birth_year=birth_year,
        hide=hide,
        start_from=start_from,
    )
    return _scan_person(raw_input, authorization, run_id)


def _scan_person(
    raw_input: str, authorization: Authorization | None, run_id: str | None
) -> ScanResult:
    from eidolon.core.authorization import record_authorization
    from eidolon.pipeline.classify import _classify_input
    from eidolon.pipeline.graph import build_graph

    auth = authorization or Authorization.unattested()
    if not auth.is_attested:
        logger.warning(
            "scan running WITHOUT an authorization attestation (recorded as "
            "'unattested'); the CLI/MCP surfaces require one"
        )

    run_id = run_id or uuid.uuid4().hex[:8]
    target = next((c.value for c in _classify_input(raw_input)), "unknown")
    record_authorization(auth, scan_id=run_id, target=target)
    graph = build_graph()
    final = graph.invoke(
        ScanState(raw_input=raw_input, run_id=run_id, authorization=auth)
    )
    scan_state = (
        final if isinstance(final, ScanState) else ScanState.model_validate(final)
    )
    return result_of(scan_state)


def load_state(scan_id: str) -> ScanState:
    """A finished scan. Raises FileNotFoundError if there is none."""
    from eidolon.core import repository

    live = repository.live_state(scan_id)
    return live or ScanState.model_validate(repository.load_scan_state(scan_id))


def verify_scan(
    scan_id: str,
    run_id: str | None = None,
    authorization: Authorization | None = None,
) -> ScanResult:
    """Scan the same person again, to prove which paths are closed."""
    state = load_state(scan_id)
    if not state.hide:
        raise ValueError("this scan has no private facts: scan again with --hide")
    # the plan can have a goal that an earlier scan gave
    lines = [f"hide:{x}" for x in state.hide] + [f"from:{x}" for x in state.start_from]
    raw = "\n".join(dict.fromkeys([*state.raw_input.splitlines(), *lines]))
    return _scan_person(raw, authorization or state.authorization, run_id)


def decide(state: ScanState, mine: list[str], not_mine: list[str]) -> ScanState:
    """Apply the decisions of the user to a finished scan, with no new search."""
    from eidolon.analysis.narrative import analysis_node
    from eidolon.analysis.threat import mitre_node
    from eidolon.pipeline.decisions import decision_node
    from eidolon.pipeline.matching import match_node

    state = state.model_copy(
        update={
            "mine": [*state.mine, *mine],
            "not_mine": [*state.not_mine, *not_mine],
        }
    )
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
    return replan(state.model_copy(update={"actions": actions}))


def replan(state: ScanState) -> ScanState:
    """Plan again from the same results, and write the report again."""
    from eidolon.pipeline.closing import close
    from eidolon.report import write_report

    old = {"paths": state.paths, "actions": state.actions}
    state = close(state, old, scanned=False)
    write_report(state)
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


def normalize_domain(value: str) -> str:
    """The registered domain of a domain name or a URL."""
    from eidolon.pipeline.orgs import domain_of
    from eidolon.sources.domains import registrable

    if not (domain := registrable(domain_of(value or ""))):
        raise ValueError(f"invalid domain: {value!r}")
    return domain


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
    from eidolon.core.repository import report_paths

    analysis = scan_state.analysis_result or {}
    paths = report_paths(scan_state.run_id)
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
        report_json=paths.get("json"),
        report_md=paths.get("md"),
        report_pdf=paths.get("pdf"),
    )


def _identifier(state: ScanState) -> str:
    primary = state.classifications[0] if state.classifications else None
    return primary.value if primary else "unknown"
