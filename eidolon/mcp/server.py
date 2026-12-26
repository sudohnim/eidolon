"""Eidolon MCP server (Phase 1 — stateless).

Exposes a *small* high-level surface over the same `run_scan` core the CLI uses,
so any MCP client (Claude Desktop / Code, or a local-model agent) can drive a
scan and read results. No database: reads go through the report repository, which
today is files and tomorrow is Postgres — the tool contract won't change.

Privacy posture — redact by default:
  - ``scan_target`` / ``get_report`` never include the plaintext-password dossier.
  - ``reveal_credentials`` is the explicit, separate gate that returns it.
So the sensitive data only crosses to the LLM client when deliberately requested.

Transport: stdio (``python -m eidolon.mcp``). The same image can later serve
HTTP for the managed/background tier without changing these tools.
"""

from __future__ import annotations

import json
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, redirect_stdout
from typing import Any

from mcp.server.fastmcp import FastMCP

from eidolon.core import jobs, progress, repository
from eidolon.core.authorization import Authorization
from eidolon.core.runner import (
    decide,
    load_state,
    mark_action,
    normalize_decision,
    result_of,
)
from eidolon.core.scope import Scope
from eidolon.core.state import ScanState
from eidolon.pipeline.closing import path_line, undecided


@asynccontextmanager
async def _protocol_only_stdout(_: FastMCP) -> AsyncIterator[None]:
    """Stdout carries the MCP protocol, so every print goes to stderr."""
    with redirect_stdout(sys.stderr):
        yield


mcp = FastMCP("eidolon", lifespan=_protocol_only_stdout)


def _authorization(authorized_by: str, reason: str) -> Authorization | None:
    """Build an Authorization from the required MCP args, or None if either is
    empty (the caller returns _authorization_error)."""
    try:
        return Authorization(operator=authorized_by, reason=reason)
    except ValueError:
        return None


def _authorization_error() -> dict:
    return {
        "status": "error",
        "error": (
            "authorization required: pass a non-empty authorized_by (operator) "
            "and reason. Every scan is written to the audit log."
        ),
    }


@mcp.tool()
def scan_target(
    authorized_by: str,
    reason: str,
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
    birth_year: int | None = None,
    hide: list[str] | None = None,
    start_from: list[str] | None = None,
) -> dict:
    """Start a privacy-OSINT scan. Returns immediately with a scan_id.

    ``authorized_by`` (the operator) and ``reason`` (why this target is being
    scanned) are REQUIRED — a scan targets a real person, so every scan is
    attributable and written to an append-only audit log. Both must be non-empty.

    The scan runs in the background and takes several minutes. Poll
    scan_status(scan_id) until it reports "done", then call get_report(scan_id).
    At most 3 scans run at a time. Provide at least one of email / phone / name /
    username (name works best with a city/state). ``orgs`` lists companies and websites
    that the USER confirmed as the target's own; a report names the candidates.
    Never add one yourself. ``mine`` and ``not_mine`` list profile links,
    addresses and employers from a report that the USER said are the target's,
    or are not; later scans of the same target remember them. ``employers``,
    ``schools``, ``past_places``, ``middle_name`` and ``birth_year`` are facts
    that the USER gave about the target. The scan compares them with the results
    to tell namesakes apart, sends them to no source, and remembers them.
    ``hide`` lists what the USER wants to keep private (address, phone, email,
    name, employer, relatives), and ``start_from`` the identifiers of this scan
    that a stranger knows. The scan then finds the paths between them: see
    get_plan. Leaked
    credentials are never in the headline result: use
    reveal_credentials(scan_id) for those.
    """
    auth = _authorization(authorized_by, reason)
    if auth is None:
        return _authorization_error()
    return jobs.start_scan(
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
        authorization=auth,
    )


@mcp.tool()
def get_plan(scan_id: str) -> dict:
    """The paths from what a stranger knows to what the user hides, and the
    easiest changes that break them. ``decide`` lists the pages that can be about
    another person: ask the USER, then call update_plan. You cannot do a change
    yourself: give the user its link.
    """
    try:
        return _plan_of(load_state(scan_id))
    except FileNotFoundError as exc:
        return {"status": "error", "error": str(exc)}


@mcp.tool()
def update_plan(
    scan_id: str,
    done: list[str] | None = None,
    skipped: list[str] | None = None,
    mine: list[str] | None = None,
    not_mine: list[str] | None = None,
) -> dict:
    """Record what the USER said about a plan, and return the new plan.

    ``done`` and ``skipped`` list ids of changes that the user did, or does not
    want: the plan then finds another way. ``mine`` and ``not_mine`` list values
    from ``decide``. Never answer for the user. Sends nothing to any source.
    """
    try:
        state = load_state(scan_id)
        if mine or not_mine:
            values = [normalize_decision(x) for x in [*(mine or []), *(not_mine or [])]]
            cut = len(mine or [])
            state = decide(state, values[:cut], values[cut:])
        for status, ids in (("done", done), ("skipped", skipped)):
            for action_id in ids or []:
                state = mark_action(state, action_id, status)
    except (FileNotFoundError, ValueError) as exc:
        return {"status": "error", "error": str(exc)}
    return _plan_of(state)


@mcp.tool()
def verify_plan(authorized_by: str, reason: str, scan_id: str) -> dict:
    """Scan the same person again, to prove which paths of a plan are closed.
    Returns a new scan_id at once: poll scan_status, then call get_plan with it.
    ``authorized_by`` and ``reason`` are REQUIRED and audit-logged.
    """
    auth = _authorization(authorized_by, reason)
    if auth is None:
        return _authorization_error()
    try:
        if not load_state(scan_id).hide:
            return {"status": "error", "error": "this scan has no plan"}
    except FileNotFoundError as exc:
        return {"status": "error", "error": str(exc)}
    return jobs.start_verify(scan_id, auth)


def _plan_of(state: ScanState) -> dict:
    return {
        "scan_id": state.run_id,
        "hide": state.hide,
        "paths": [
            {"path": path_line(p)}
            | p.model_dump(include={"id", "status", "fixable", "back"})
            for p in state.paths
        ],
        "changes": [a.model_dump(exclude={"github"}) for a in state.actions],
        "decide": [
            {"page": step.label, "value": value} for step, value in undecided(state)
        ],
    }


@mcp.tool()
def scan_batch(
    authorized_by: str,
    reason: str,
    targets: list[dict[str, str]],
    max_concurrency: int = 3,
) -> dict:
    """Start a batch of privacy-OSINT scans (SCALE.1). Returns immediately with
    a batch_id.

    ``authorized_by`` (operator) and ``reason`` are REQUIRED and cover the whole
    batch; each target's scan is audit-logged individually.

    Each target is a dict with keys email / phone / name / username / city /
    state / zip_code. It needs an email, phone, name or username, and a name
    works best with a city/state.
    At most 3 scans or batches run at a time. scan_status(batch_id) shows each
    target with its score or its error; read a target that is done with
    get_report(scan_id), also while the others still run.
    """
    auth = _authorization(authorized_by, reason)
    if auth is None:
        return _authorization_error()
    return jobs.start_batch(targets, max_concurrency, authorization=auth)


@mcp.tool()
def scan_scope(authorized_by: str, reason: str, scope_file: str) -> dict:
    """Look up the hosts in a scope file: open ports, product versions and
    possible CVEs. Returns immediately with a scan_id.

    ``scope_file`` is the absolute path of a TOML file that the USER wrote (see
    scope.example.toml). It states which hosts they have permission to test.
    NEVER create or change this file yourself. If there is none, ask the user.

    The lookup sends no traffic to the hosts, unless the user lists tools in
    ``active`` in the file. Every CVE is possible, not confirmed, because it
    comes from the version number only.
    ``authorized_by`` (operator) and ``reason`` are REQUIRED and audit-logged.
    At most 3 scans run at a time. Poll scan_status(scan_id) until it reports
    "done", then call get_report(scan_id).
    """
    auth = _authorization(authorized_by, reason)
    if auth is None:
        return _authorization_error()
    try:
        scope = Scope.load(scope_file)
    except ValueError as exc:
        return {"status": "error", "error": str(exc)}
    return jobs.start_scope_scan(scope, auth)


@mcp.tool()
def scan_company(
    authorized_by: str,
    reason: str,
    company: str,
    domains: list[str],
    not_mine: list[str] | None = None,
    scope_file: str | None = None,
) -> dict:
    """Find what a company has online: domains, host names, addresses, open
    services, possible CVEs, and names that a stranger can take over. Returns
    immediately with a scan_id.

    ``domains`` lists the domains that the USER said the company owns, at least
    one. ``not_mine`` lists domains from a report that the USER said are not the
    company's. Never add a domain yourself: the report shows the unclear ones, so
    ask the user. The scan sends no traffic to the hosts, unless ``scope_file``
    is the path of a scope file that the USER wrote (see scan_scope): then its
    active tools test the hosts in that file. NEVER create or change that file.
    When it has ``staff`` email domains, the scan also looks up the leaked data of
    those people, and does a personal scan of each one (at most 20).

    A second scan of the same company continues its inventory, and ``alerts`` in
    the result lists what is new. ``authorized_by`` (operator) and ``reason`` are
    REQUIRED and audit-logged. At most 3 scans run at a time. Poll
    scan_status(scan_id) until it reports "done", then call get_report(scan_id).
    """
    auth = _authorization(authorized_by, reason)
    if auth is None:
        return _authorization_error()
    try:
        scope = Scope.load(scope_file) if scope_file else None
    except ValueError as exc:
        return {"status": "error", "error": str(exc)}
    return jobs.start_company_scan(company, domains, not_mine, auth, scope)


@mcp.tool()
def scan_status(scan_id: str) -> dict:
    """Check a scan or batch started by a scan_* tool: status is
    running | done | error. While a scan runs, ``progress`` tells its stage and
    the sources that still run.

    For a single target scan: when done, includes the headline result (risk,
    summary, top risks, report paths) and ``skipped_sources``: what did not run
    and which subscription or key turns it on. ALWAYS show that list to the user,
    because a skipped source is unknown, not clean. Do the same with
    ``failed_sources`` in the result. For a batch id, ``scans`` has the status,
    scan_id and score of each target.
    Then call get_report(scan_id).
    """
    batch = jobs.get_batch(scan_id)
    if batch is not None:
        return _batch_status(batch)
    job = jobs.get_job(scan_id)
    if job is None:
        # Unknown to this process (e.g. the server restarted) — recover from disk.
        if repository.report_paths(scan_id):
            return {
                "scan_id": scan_id,
                "status": "done",
                "result": _saved_result(scan_id),
                "skipped_sources": _skipped_sources(scan_id),
                "note": "recovered from a saved report (not tracked in memory)",
            }
        return {
            "scan_id": scan_id,
            "status": "unknown",
            "error": "no such scan in this server",
        }
    out: dict = {"scan_id": scan_id, "status": job["status"]}
    if job["status"] == "running":
        out["progress"] = progress.get(scan_id)
    elif job["status"] == "done":
        out["result"] = job["result"]
        out["skipped_sources"] = _skipped_sources(scan_id)
    elif job["status"] == "error":
        out["error"] = job["error"]
    return out


def _batch_status(batch: jobs.BatchJob) -> dict:
    """Each target of a batch, with its headline result as soon as it is done."""
    scans = []
    for scan in batch["scans"]:
        row: dict = {"target": scan["target"], "status": scan["status"]}
        if scan["scan_id"]:
            row["scan_id"] = scan["scan_id"]
        if scan["status"] == "running":
            row["stage"] = progress.get(scan["scan_id"])["stage"]
        if result := scan["result"]:
            row |= {
                "risk_score": result.risk_score,
                "risk_level": result.risk_level,
                "failed_sources": result.failed_sources,
                "report": result.report_md,
            }
        if scan["error"]:
            row["error"] = scan["error"]
        scans.append(row)
    out: dict = {
        "batch_id": batch["batch_id"],
        "status": batch["status"],
        "total": len(scans),
        "done": sum(scan["status"] == "done" for scan in scans),
        "scans": scans,
    }
    if batch["error"]:
        out["error"] = batch["error"]
    return out


def _saved_result(scan_id: str) -> dict | None:
    try:
        state = ScanState.model_validate(repository.load_scan_state(scan_id))
    except Exception:
        return None  # a report of an old version
    return result_of(state).model_dump()


def _skipped_sources(scan_id: str) -> list[str]:
    """Sources that were not checked (no token), read from the saved scan state.

    New artifacts carry the typed ``results`` envelope — read it through the
    domain API. Old (pre-Finding-domain) artifacts fall back to scanning the
    legacy ``*_result`` entries.
    """
    try:
        data = repository.load_scan_state(scan_id)
    except Exception:
        return []
    if data.get("results"):
        return ScanState.model_validate(data).skipped_sources()
    return [
        f"{val.get('tool', key)}: {val.get('error', 'not checked')}"
        for key, val in data.items()
        if isinstance(val, dict) and val.get("status") == "skipped"
    ]


@mcp.tool()
def list_scans() -> list[dict]:
    """List previously run scans (newest first): scan_id, identifier, date, paths."""
    return [ref.model_dump() for ref in repository.list_scans()]


@mcp.tool()
def get_report(scan_id: str, fmt: str = "md") -> str:
    """Return a scan's report. ``fmt`` is 'md' (default) or 'json'.

    Both leave out the leaked-credentials details; call
    reveal_credentials(scan_id) to see those. The JSON has no empty fields and
    no proof data; call get_evidence(scan_id) for that.
    """
    content = repository.get_report(scan_id, fmt)
    if fmt == "md":
        return _strip_dossier(content)
    state = _mask_credentials(json.loads(content))
    # the top level has each finding too, there merged over all sources
    for result in state.get("results", {}).values():
        result["findings"] = len(result.get("findings") or [])
    return json.dumps(_compact(state), ensure_ascii=False, separators=(",", ":"))


@mcp.tool()
def reveal_credentials(scan_id: str) -> str:
    """Return the leaked-credentials dossier for a scan (plaintext passwords).

    This is the explicit gate for the most sensitive output — only call it when
    the user has clearly asked to see the actual leaked credentials.
    """

    from eidolon.report import dossier_lines

    live = repository.live_state(scan_id)
    state = live or ScanState.model_validate(repository.load_scan_state(scan_id))
    lines = dossier_lines(state)
    if not lines:
        return f"No leaked credentials on record for scan {scan_id}."
    if not live:
        lines.append(
            "Passwords show as ******** because they are never stored on disk. "
            "To see them, scan the target again in this session."
        )
    return "\n".join(lines)


@mcp.tool()
def get_evidence(scan_id: str, source: str | None = None) -> dict:
    """Return per-source provenance for a scan (EVIDENCE.3).

    Operator/audit surface: for each ran source, the tool version, vendor host,
    latency, the sha256 of the raw response (replayable), whether the request
    egressed via a proxy, and the source's status/reason. Optional ``source``
    filters to one source name. Never contains the target's harvested data —
    provenance only.
    """
    try:
        state = ScanState.model_validate(repository.load_scan_state(scan_id))
    except Exception as exc:
        return {"scan_id": scan_id, "error": f"cannot load scan state: {exc}"}

    rows = []
    for name, sr in state.results.items():
        if source and name != source:
            continue
        ev = sr.evidence
        rows.append(
            {
                "source": name,
                "status": sr.status,
                "detail": sr.detail,
                "tool_version": ev.tool_version if ev else "",
                "source_host": ev.source_host if ev else "",
                "latency_ms": ev.latency_ms if ev else 0,
                "response_sha256": ev.response_sha256 if ev else "",
                "egress_proxied": bool(ev.egress_proxied) if ev else False,
            }
        )
    return {"scan_id": scan_id, "sources": rows}


def _mask_credentials(node: Any) -> Any:
    """Mask the leaked values in every credential record of a state dump."""
    if isinstance(node, list):
        return [_mask_credentials(n) for n in node]
    if isinstance(node, str) and node.startswith("credential:"):
        # the last part of a credential dedup_key is the hash
        return node.rpartition(":")[0]
    if not isinstance(node, dict):
        return node
    secret = (
        ("password", "password_hash", "address", "phone")
        if node.get("kind") == "credential"
        else ()
    )
    return {
        k: "********" if k in secret and v else _mask_credentials(v)
        for k, v in node.items()
    }


def _compact(node: Any) -> Any:
    """Drop empty fields and the proof data; False and 0 are values."""
    if isinstance(node, list):
        return [_compact(n) for n in node]
    if not isinstance(node, dict):
        return node
    small = {
        k: _compact(v) for k, v in node.items() if k not in ("provenance", "evidence")
    }
    return {k: v for k, v in small.items() if v not in (None, "", [], {})}


def _strip_dossier(md: str) -> str:
    """Remove the leaked-data dossier section from a rendered markdown report.

    Keep this heading in sync with report.py's dossier heading.
    """
    lines = md.splitlines()
    start = next(
        (i for i, ln in enumerate(lines) if ln.strip() == "## Your Actual Leaked Data"),
        None,
    )
    if start is None:
        return md
    # absorb the '---' separator that precedes the heading
    cut = start
    j = start - 1
    while j >= 0 and not lines[j].strip():
        j -= 1
    if j >= 0 and lines[j].strip() == "---":
        cut = j
    # the section runs until the next H2
    end = next(
        (i for i in range(start + 1, len(lines)) if lines[i].startswith("## ")),
        len(lines),
    )
    notice = [
        "",
        "_Leaked credentials hidden. Call reveal_credentials(scan_id) to view._",
        "",
    ]
    return "\n".join(lines[:cut] + notice + lines[end:])
