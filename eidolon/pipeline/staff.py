"""The leaked data of the staff, and a personal scan of each person in it.

It reads only the email domains that the scope file permits.
"""

from __future__ import annotations

from collections import Counter

from eidolon import config
from eidolon.core.authorization import Authorization
from eidolon.core.batch import run_batch
from eidolon.core.findings import StaffLeak
from eidolon.core.request import ScanRequest, is_email
from eidolon.core.state import ScanState, SourceResult, StaffScan
from eidolon.pipeline.cves import skipped
from eidolon.sources.base import collect
from eidolon.sources.staff_leaks import (
    StaffBreaches,
    StaffBreachesInput,
    StaffLogins,
    StaffLoginsInput,
)

MAX_PEOPLE = 20


def staff_leaks(
    permitted: list[str], owned: set[str]
) -> tuple[dict[str, SourceResult], list[StaffLeak]]:
    results = {
        f"Staff of {domain}": skipped(
            f"Staff of {domain}",
            "not checked - the scan did not prove that this domain is yours, so add "
            "it with --domain",
        )
        for domain in permitted
        if domain not in owned
    }
    domains = [d for d in permitted if d in owned]
    if domains:
        found = collect(StaffLogins(), StaffLoginsInput(domains=domains))
        results["Stolen staff logins"] = found
    for domain in domains:
        found = collect(StaffBreaches(), StaffBreachesInput(domain=domain))
        results[f"Staff of {domain} in breaches"] = found
    leaks = [
        f for r in results.values() for f in r.findings if isinstance(f, StaffLeak)
    ]
    return results, leaks


def scan_people(
    leaks: list[StaffLeak], permitted: list[str], authorization: Authorization
) -> tuple[dict[str, SourceResult], list[StaffScan]]:
    """Scan the staff with a leak, those with a stolen login first."""
    count: Counter[str] = Counter()
    for leak in leaks:
        if is_email(leak.login) and leak.login.rpartition("@")[2] in permitted:
            count[leak.login] += 1 if leak.breach else 1000
    people = [email for email, _ in count.most_common()]
    results: dict[str, SourceResult] = {}
    label = "Personal scans of the staff"
    if len(people) > MAX_PEOPLE:
        more = len(people) - MAX_PEOPLE
        who = "1 person" if more == 1 else f"{more} people"
        detail = f"not checked for {who} - the limit is {MAX_PEOPLE}"
        results[label] = skipped(label, detail)
    people = people[:MAX_PEOPLE]
    states: list[ScanState] = []
    try:
        targets = [ScanRequest(email=email) for email in people]
        states = run_batch(targets, authorization=authorization)
        error = f"{len(people) - len(states)} of {len(people)} scans failed"
    except Exception as exc:  # the company report is still useful
        error = config.scrub(str(exc))
    if len(states) < len(people):
        label = "Failed personal scans"
        results[label] = SourceResult(name=label, status="error", detail=error)
    scans = []
    for state in states:
        analysis = state.analysis_result or {}
        scans.append(
            StaffScan(
                email=state.classifications[0].value,
                scan_id=state.run_id,
                risk_score=analysis.get("overall_risk_score"),
                risk_level=str(analysis.get("overall_risk_level") or ""),
                top_risks=analysis.get("top_risks") or [],
            )
        )
    return results, scans
