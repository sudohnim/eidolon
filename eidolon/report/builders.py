"""Report content derivation — one typed ``ReportModel`` per scan (REFACTOR.6).

Facts come from ``state.findings`` (the Finding domain), narrative and
derived guidance from ``state.analysis_result``, the threat vocabulary from
``state.mitre_result``, and per-run coverage from ``state.results``. The
renderers only lay the model out; neither may invent or drop content.
"""

from __future__ import annotations

import json
import re
import shlex
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Iterable, cast
from urllib.parse import quote, urlencode

from eidolon.analysis.facts import area_records, place_key, plain_case, score_parts
from eidolon.core.assets import Asset
from eidolon.core.findings import (
    Account,
    BrokerExposure,
    Confidence,
    CorporateRecord,
    CourtRecord,
    Credential,
    ExposedHost,
    Finding,
    HostIssue,
    InfostealerLog,
    Paste,
    PersonRecord,
    Severity,
    StaffLeak,
    Vulnerability,
    confidence_rank,
)
from eidolon.core.registry import resolve_name
from eidolon.core.state import ScanState
from eidolon.pipeline.closing import path_line
from eidolon.report.sections import (
    ActionItem,
    Actions,
    BazzellOptOuts,
    Changes,
    Coverage,
    CoverageRow,
    Dossier,
    DossierGroup,
    DossierRecord,
    EgressRow,
    EvidenceRow,
    KnownGroup,
    LockedSources,
    OptOutItem,
    RemediationGroup,
    ReportAppendix,
    ReportHeader,
    ReportModel,
    RunHealth,
    SelectorRow,
    ThreatSection,
    ThreatTechnique,
    TrainingPile,
    WebProperty,
)
from eidolon.report.text import (
    _KNOWN_GROUPS,
    _MECH_LABELS,
    _REMEDIATION_GROUPS,
    _SOURCE_LABELS,
    _SOURCE_ORDER,
    HOSTS_INTRO,
    LOCKED_INTRO,
    THREAT_INTRO,
    TRAINING_PILE_INTRO,
    TRAINING_PILE_OPT_OUT_NOTE,
    TRAINING_PILE_OPT_OUT_STEPS,
    _clean_cred_address,
    _clean_cred_hash,
    _clean_cred_username,
    _rem_item,
)
from eidolon.sources.nvd import cpe_parts, product_label
from eidolon.utils import load_data

_BAZZELL_DB = Path(__file__).resolve().parent.parent / "data" / "bazzell_brokers.json"


# ── Section builders (each returns None when the section has no content) ─────


def _build_dossier(findings: list[Finding]) -> Dossier | None:
    """The leaked-credentials dossier, grouped by source breach.

    The reveal path is ``DossierRecord.display()`` — nothing else reads the
    SecretStr. Values are cleaned at build time (display cleaning is content
    derivation); the plaintext surfaces only at render time.
    """
    by_db: dict[str, list[DossierRecord]] = {}
    for f in findings:
        if not isinstance(f, Credential):
            continue
        raw_hash, algo = (
            _clean_cred_hash(f.password_hash) if f.password_hash else ("", "")
        )
        if raw_hash == "********":
            algo = f.hash_algo
        record = DossierRecord(
            username=_clean_cred_username(f.username),
            password=f.password,
            password_hash=raw_hash,
            hash_algo=algo,
            address=_clean_cred_address(f.address),
            phone=f.phone,
        )
        if record.display():
            db = f.source_breach or "Unknown source"
            by_db.setdefault(db, []).append(record)
    if not by_db:
        return None
    groups = [DossierGroup(source=db, records=items) for db, items in by_db.items()]
    n = sum(len(g.records) for g in groups)
    return Dossier(
        intro=(
            f"Criminals share {n} record(s) with your email, from {len(groups)} "
            "leak(s). We hide the passwords here. To see them, ask your AI assistant "
            "to reveal the credentials of this scan."
        ),
        groups=groups,
    )


def _first(items: Iterable[object], count: int, rest: str) -> list[str]:
    """The first items, then one line with the number of the others."""
    shown = [str(i) for i in items]
    more = len(shown) - count
    # one hidden item needs as much space as the line that counts it
    return shown if more < 2 else [*shown[:count], rest.format(more)]


def _build_threat(state: ScanState) -> ThreatSection | None:
    techniques = state.mitre_techniques
    if not techniques:
        return None
    out = ThreatSection(intro=THREAT_INTRO)
    for t in techniques:
        out.techniques.append(
            ThreatTechnique(
                headline=t.headline or t.name,
                severity=(t.severity or "").upper(),
                what_it_is=t.what_it_is,
                why_this_finding=t.why_this_finding,
                evidence=_first(t.evidence, 10, "and {} more"),
                reference=f"{t.technique_id} {t.name} ({t.tactic})",
                url=t.url,
            )
        )
    return out


def _build_training_pile(state: ScanState) -> TrainingPile | None:
    props = state.generic_findings("web_presence")
    if not props:
        return None
    total = sum(int(f.payload.get("capture_count", 0) or 0) for f in props)
    index_id = str((props[0].payload.get("index_id") if props[0].payload else "") or "")
    return TrainingPile(
        intro=TRAINING_PILE_INTRO,
        headline=(f"{len(props)} site(s) or profile(s), {total} saved page(s):"),
        index_id=index_id,
        properties=[
            WebProperty(
                target=str(f.payload.get("target", "")),
                capture_count=int(f.payload.get("capture_count", 0) or 0),
                sample_url=str(f.payload.get("sample_url", "")),
            )
            for f in props
        ],
        opt_out_steps=TRAINING_PILE_OPT_OUT_STEPS,
        opt_out_note=TRAINING_PILE_OPT_OUT_NOTE,
    )


def _build_actions(analysis: dict) -> Actions | None:
    findings_ctx = analysis.get("findings_context") or []
    active = [
        f
        for f in findings_ctx
        if f.get("removable") is not False and f.get("account_is_active") is True
    ]
    breach_only = [
        f
        for f in findings_ctx
        if f.get("removable") is not False and f.get("account_is_active") is not True
    ]
    no_action = [f for f in findings_ctx if f.get("removable") is False]

    def _item(f: dict) -> ActionItem:
        return ActionItem(
            name=str(f.get("name", "")),
            what_it_is=str(f.get("what_it_is", "")),
            why_it_matters=str(f.get("why_it_matters", "")),
            how_to_remove=str(f.get("how_to_remove") or ""),
            removal_label=_MECH_LABELS.get(str(f.get("removal_mechanism") or ""), ""),
        )

    if not (active or breach_only or no_action):
        return None
    return Actions(
        active_intro=(
            "You have confirmed active accounts on these services. "
            "Delete the account and/or submit a data deletion request."
        ),
        active=[_item(f) for f in active],
        breach_intro=(
            "Your data appeared in breaches from these services. You may not have an "
            "active account, but you can still submit a CCPA or GDPR deletion request. "
            "Breach archive copies held by third parties cannot be removed."
        ),
        breach_only=[_item(f) for f in breach_only],
        no_action_intro=(
            "These findings are in public archives or threat intel datasets. "
            "No removal is possible."
        ),
        no_action=[_item(f) for f in no_action],
    )


def _load_bazzell_db() -> dict[str, dict]:
    """domain -> broker entry map from bazzell_brokers.json."""
    try:
        entries = cast(list, load_data("bazzell_brokers.json"))
        return {e["domain"]: e for e in entries}
    except Exception:
        return {}


def _build_bazzell(findings: list[Finding]) -> BazzellOptOuts | None:
    """Priority opt-outs from the found brokers × the Bazzell removal DB."""
    exposures = [f for f in findings if isinstance(f, BrokerExposure)]
    if not exposures:
        return None
    db = _load_bazzell_db()
    tier1: list[OptOutItem] = []
    manual: list[OptOutItem] = []
    easyoptouts_count = 0
    for f in exposures:
        domain = (f.domain or "").lower().removeprefix("www.")
        entry = db.get(domain)
        if not entry:
            continue
        item = OptOutItem(
            name=str(entry.get("name", f.broker)),
            url=str(entry.get("optout_url", "")),
            days=str(entry.get("estimated_days_to_remove", "?")),
            notes=str(entry.get("notes", "")),
        )
        if entry.get("tier") == 1:
            tier1.append(item)
        if entry.get("easyoptouts_covered"):
            easyoptouts_count += 1
        else:
            manual.append(item)
    if not (tier1 or manual):
        return None
    return BazzellOptOuts(
        easyoptouts_covers=easyoptouts_count, tier1=tier1, manual=manual
    )


def _score_basis(state: ScanState, score: object) -> str:
    parts = score_parts(state)
    if not parts or min(sum(points for _, points in parts), 100) != score:
        return ""
    return ", ".join(f"{reason} (+{points})" for reason, points in parts)


def _score_warning(state: ScanState) -> str:
    """A search that failed adds no points, which is not good news."""
    failed = [
        _SOURCE_LABELS.get(name, name)
        for name, r in state.results.items()
        if r.status == "error" and name not in state.carried
    ]
    if not failed:
        return ""
    return f"The real risk can be higher. These gave no answer: {', '.join(failed)}."


def _unanswered(state: ScanState) -> list[str]:
    """Searches with no full answer; a missing key is in its own section."""
    items = []
    for name, r in state.results.items():
        label = _SOURCE_LABELS.get(name, name)
        if date := state.carried.get(name):
            items.append(f"{label}: no answer today. We used the results of {date}")
        elif r.status == "error":
            reason = state.failure(name).partition("Reason: ")[2]
            reason = re.sub(
                r"(\d{3,}) minutes", lambda m: f"{round(int(m[1]) / 60)} hours", reason
            )
            items.append(f"{label}: no answer" + (f" ({reason})" if reason else ""))
        elif r.status == "skipped" and not r.locked_keys:
            items.append(f"{label}: {r.detail or 'not checked'}")
        elif partial := str(r.detail or "").partition("INCOMPLETE: ")[2]:
            items.append(f"{label}: {partial}")
    if items:
        items.append("No answer does not mean that there is nothing. Scan again later.")
    return items


def _confidence_summary(findings: list[Finding]) -> str:
    """Confidence-qualified basis for the score — what an analyst needs to judge
    how much the number is worth."""
    counts: dict[str, int] = {}
    for f in findings:
        key = getattr(f.confidence, "value", str(f.confidence))
        counts[key] = counts.get(key, 0) + 1
    scored = [
        f"{counts[k]} {k}"
        for k in ("confirmed", "probable", "possible")
        if counts.get(k)
    ]
    basis = ", ".join(scored) or "no verified findings"
    excluded = counts.get("unverified", 0)
    tail = f"; {excluded} unverified excluded" if excluded else ""
    return f"{basis}{tail}"


def _build_selectors(state: ScanState, findings: list[Finding]) -> list[SelectorRow]:
    """Pivot lineage: every selector searched on, how it was obtained, and what
    it produced. A derived selector caps the confidence of its findings, so this
    is where an analyst sees WHY a pile of hits is rated unverified."""
    counts: dict[str, int] = {}
    for f in findings:
        if f.selector:
            counts[f.selector] = counts.get(f.selector, 0) + 1
    rows = [
        SelectorRow(
            value=sel.value,
            origin=sel.origin,
            derivation=sel.derivation,
            confidence=getattr(sel.confidence, "value", str(sel.confidence)),
            finding_count=counts.get(sel.value, 0),
        )
        for sel in state.selectors
    ]
    rows.sort(key=lambda r: (r.origin != "input", -r.finding_count, r.value))
    return rows


def _build_changes(state: ScanState) -> "Changes | None":
    """Temporal section: what appeared / disappeared since the previous scan."""
    d = state.diff
    if not d or not d.compared:
        return None
    if not (d.new_findings or d.resolved_findings):
        return None
    return Changes(
        intro=(
            f"_Compared against the previous scan of this target: "
            f"{len(d.new_findings)} new, {len(d.resolved_findings)} no longer "
            f"present, {d.unchanged_count} unchanged"
            + (
                f", {len(d.unchecked_findings)} unknown because a source did not "
                "finish"
                if d.unchecked_findings
                else ""
            )
            + "._"
        ),
        new_findings=list(d.new_findings)[:15],
        resolved_findings=list(d.resolved_findings)[:15],
    )


def _build_locked(state: ScanState) -> LockedSources | None:
    rows = [
        CoverageRow(
            label=source,
            summary=re.sub(
                r"SKIPPED\. (\S+) is not set\. (.*)", r"\2 (key name: \1)", how
            ).replace("SKIPPED. ", ""),
        )
        for source, how in state.locked_sources()
    ]
    return LockedSources(intro=LOCKED_INTRO, rows=rows) if rows else None


MAX_ISSUES = 25


def _host_groups(state: ScanState, issues_by_host: bool = True) -> list[KnownGroup]:
    """One group per host, then one group per product with its worst CVEs."""
    hosts = {h.ip: h for h in state.findings_of(ExposedHost)}
    groups: list[KnownGroup] = []
    for sel in state.selectors:
        host = hosts.get(sel.value)
        if host is None:
            continue
        ports = ", ".join(str(p) for p in host.ports) or "none"
        saw = " and ".join(s.capitalize() for s in host.sources)
        items = [f"Open ports that {saw} saw: {ports}"]
        items += [f"Service: {service}" for service in host.services]
        for cpe in host.cpes:
            label = product_label(cpe)
            nvd = state.results.get(f"NVD {label}")
            if not cpe_parts(cpe)[2]:
                items.append(f"{label}: NOT CHECKED, the version is unknown")
            elif nvd is None or nvd.status != "ok":
                items.append(f"{label}: NOT CHECKED, the CVE lookup failed")
            else:
                items.append(f"{label}: {nvd.summary}")
        names = f" ({sel.derivation})" if sel.derivation else ""
        groups.append(KnownGroup(title=f"Host {host.ip}{names}", items=items))
    unseen = [s.value for s in state.selectors if s.value not in hosts]
    if unseen:
        items = [f"No data for: {', '.join(unseen)}"]
        groups.append(KnownGroup(title="Hosts Not Checked", items=items))

    by_host: dict[str, list[HostIssue]] = {}
    for issue in sorted(
        state.findings_of(HostIssue) if issues_by_host else [],
        key=lambda i: (list(Severity).index(i.severity), -(i.cvss or 0)),
    ):
        by_host.setdefault(issue.ip, []).append(issue)
    for ip, issues in by_host.items():
        items = []
        for i in issues[:MAX_ISSUES]:
            score = f"{i.cvss} {i.severity.value}" if i.cvss else i.severity.value
            facts = ", ".join([score, i.location, *i.cve_ids[:3]])
            fix = f" Solution: {i.solution[:200]}" if i.solution else ""
            items.append(f"{i.title} ({facts}){fix}")
        if len(issues) > MAX_ISSUES:
            items.append(f"The JSON file lists the other {len(issues) - MAX_ISSUES}.")
        groups.append(KnownGroup(title=f"Possible Issues on {ip}", items=items))

    by_product: dict[str, list[Vulnerability]] = {}
    for v in sorted(
        state.findings_of(Vulnerability),
        key=lambda v: (not v.exploited, -(v.cvss or 0), v.cve_id),
    ):
        by_product.setdefault(v.product, []).append(v)
    for product, cves in by_product.items():
        bands = Counter(v.severity.value if v.cvss else "not scored" for v in cves)
        order = [*(s.value for s in Severity), "not scored"]
        items = ["Count: " + ", ".join(f"{bands[b]} {b}" for b in order if bands[b])]
        for v in cves[:5]:
            score = f"{v.cvss} {v.severity.value}" if v.cvss else "not scored"
            alert = ", **attackers use it now**" if v.exploited else ""
            text = v.summary if len(v.summary) <= 160 else v.summary[:157] + "..."
            items.append(f"{v.cve_id} ({score}{alert}): {text}")
        if len(cves) > 5:
            items.append(f"The JSON file lists the other {len(cves) - 5}.")
        title = f"Possible CVEs: {product or 'other products on the hosts'}"
        groups.append(KnownGroup(title=title, items=items))
    return groups


#: the fields of a profile page that help a reader to recognize it
_CLUES = (
    ("fullname", "the name"),
    ("location", "the location"),
    ("city", "the city"),
    ("country", "the country"),
    ("company", "the employer"),
    ("school", "the school"),
    ("bio", "the text"),
    ("description", "the text"),
    ("website", "the website"),
    ("emails", "the email"),
    ("phones", "the phone number"),
)


#: the sites that most readers know come first in a long list
_WELL_KNOWN = frozenset(
    "Instagram TikTok LinkedIn GitHub Reddit Twitter Facebook Paypal Venmo Discord "
    "Pinterest Snapchat Twitch Spotify Steam Medium".split()
)

#: what a site writes when the user did not fill in the field
_NO_CLUE = re.compile(r"\W*|xx|unknown|none|null|n/?a|no bio yet\W*", re.I)


def _why(finding: Finding) -> str:
    """What matches the target and what does not."""
    return _reason(
        finding.payload.get("matches", []), finding.payload.get("conflicts", [])
    )


def _reason(matches: list[str], conflicts: list[str]) -> str:
    same, other = ", ".join(matches), ", ".join(conflicts)
    return f" Matches you: {same}." * bool(same) + f" Differs: {other}." * bool(other)


def _ties(*findings: Finding, but: Iterable[str] = ()) -> list[str]:
    """The other results of the same person, and what ties them together."""
    ties: dict[str, set[str]] = {}
    for f in findings:
        for kind, labels in f.payload.get("same_as", {}).items():
            ties.setdefault(kind, set()).update(set(labels) - set(but))
    return [
        (
            f"a link with {', '.join(sorted(labels))}"
            if kind == "link"
            else f"the same {kind} as {', '.join(sorted(labels))}"
        )
        for kind, labels in ties.items()
        if labels
    ]


def _name_only(a: Account) -> bool:
    return (
        a.confidence == Confidence.UNVERIFIED
        and a.payload.get("matches") == ["name"]
        and not a.payload.get("other_person")
    )


def _clues(a: Account) -> str:
    profile = a.payload.get("profile") or {}
    clues = [
        f"{label} {str(profile[key])[:80]}"
        for key, label in _CLUES
        if not _NO_CLUE.fullmatch(str(profile.get(key) or "").strip())
        and "is on Facebook" not in str(profile[key])
        # a name that only repeats the username says nothing
        and str(profile[key]).lower() != a.selector.lower()
    ]
    year = re.search(r"\b(19|20)\d\d\b", str(profile.get("created_at")))
    clues += _ties(a)
    if not clues:
        return ""
    shown = " and ".join(filter(None, (", ".join(clues[:-1]), clues[-1])))
    since = f" (opened in {year[0]})" if year else ""
    return f"{a.platform} shows {shown}{since}.{_why(a)} {a.url}"


def _people(accounts: list[Account]) -> list[str]:
    """The different names on profiles; "Jane" and "Jane Doe" can be one person."""
    shown = {
        frozenset(re.findall(r"\w+", name.lower())): name
        for a in accounts
        if (name := str((a.payload.get("profile") or {}).get("fullname") or ""))
        and name.lower() != a.selector.lower()
    }
    return [n for words, n in shown.items() if not any(words < w for w in shown)]


def _candidate_groups(state: ScanState) -> list[KnownGroup]:
    """Profiles found by username only, with what each one shows."""
    accounts = [
        a
        for a in state.findings_of(Account)
        if not a.active and a.confidence != Confidence.CONFIRMED
    ]
    accounts.sort(key=lambda a: -confidence_rank(a.confidence))
    others = [a for a in accounts if a.payload.get("other_person")]
    accounts = [a for a in accounts if a not in others]
    maybe = [a for a in accounts if a.confidence != Confidence.UNVERIFIED]
    names = [a for a in accounts if _name_only(a)]
    guesses = [a for a in accounts if a not in maybe and a not in names]
    groups = [
        KnownGroup(title="Accounts That May Be Yours", items=_account_items(maybe)),
        KnownGroup(
            title="Same Name, but Nothing Else Matches",
            items=_name_only_items(names),
        ),
        KnownGroup(title="Accounts With This Username", items=_account_items(guesses)),
        KnownGroup(title="Probably Other People", items=_other_items(others)),
    ]
    if len(people := _people(accounts + others)) > 2:
        groups[2].items.append(
            f"These accounts show {len(people)} different names, so several people "
            "use this username."
        )
    return [g for g in groups if g.items]


def _name_only_items(accounts: list[Account]) -> list[str]:
    if not accounts:
        return []
    lines = [
        f"{a.platform}: {a.url}" + _why(a).replace(" Matches you: name.", "")
        for a in accounts
    ]
    return [
        "Another person with your name can own these, so they do not change your "
        "score. If one is yours, tell the next scan.",
        *_first(lines, MAX_ISSUES, "{} more. The results file has all"),
    ]


def _account_items(accounts: list[Account]) -> list[str]:
    shown = [a for a in accounts if _clues(a)][:MAX_ISSUES]
    items = [_clues(a) for a in shown]
    if rest := [a.platform for a in accounts if a not in shown]:
        rest.sort(key=lambda p: p not in _WELL_KNOWN)
        some = ", ".join(rest[:6])
        items.append(
            f"{len(rest)}{' more' * bool(items)} "
            f"{'site has' if len(rest) == 1 else 'sites have'} an "
            f"account with this username, such as {some}. We saw no details there, so "
            "they can belong to anyone. The results file lists them all."
        )
    return items


def _other_items(others: list[Account]) -> list[str]:
    def sign(a: Account) -> str:
        return re.sub("^(country|name|place) ", "", a.payload["other_person"])

    sites = [a for a in others if a.title == "Website"]
    named = [f"{a.platform} ({sign(a)})" for a in others if a not in sites][:MAX_ISSUES]
    return [f"These accounts point to another person: {', '.join(named)}."] * bool(
        named
    ) + [
        f"This website has your name, but probably another owner ({sign(a)}): "
        f"{a.url}"
        for a in sites
    ]


def _link_groups(state: ScanState) -> list[KnownGroup]:
    """The other names and emails that a source ties to the target."""
    searched = {c.value.lower() for c in state.classifications}
    facts = [
        f
        for f in state.generic_findings("footprint_element")
        if f.payload.get("element_type") in ("EMAILADDR", "HUMAN_NAME")
        and f.confidence != Confidence.UNVERIFIED
        and f.title.lower() not in searched
    ]
    grouped: dict[str, list[str]] = {}
    for f in sorted(facts, key=lambda f: -confidence_rank(f.confidence)):
        source = _SOURCE_LABELS.get(f.provenance.source, f.provenance.source)
        grouped.setdefault(f.title, []).append(f"{source}, {f.confidence.value}")
    items = [f"{title} ({'; '.join(why)})" for title, why in grouped.items()]
    if not items:
        return []
    return [KnownGroup(title="Other Names and Emails", items=items[:MAX_ISSUES])]


def _closing_groups(state: ScanState) -> list[KnownGroup]:
    """The paths to the private facts, and the plan."""

    def lines(status: str, fixable: bool = True) -> list[str]:
        found = [p for p in state.paths if (p.status, p.fixable) == (status, fixable)]
        items = [path_line(p) + " (it is back)" * p.back for p in found]
        return _first(items, MAX_ISSUES, "{} more. The results file has all")

    def steps(status: str) -> list[str]:
        when = {"done": "Look again on {}", "open": "", "proven": ""}[status]
        return [
            ". ".join(filter(None, [a.title, a.how, when.format(a.check_on)]))
            + (f": {a.url}" if a.url and status == "open" else "")
            for a in state.actions
            if a.status == status
        ]

    if not state.hide:
        return []
    plan = steps("open")
    if plan:
        plan.append(
            f"To go through them one at a time: uv run eidolon fix {state.run_id}"
        )
    maybe = lines("undecided")
    if maybe:
        maybe.append(
            "The plan leaves these out until you say if they are about you: "
            f"uv run eidolon fix {state.run_id}"
        )
    groups = [
        KnownGroup(title="The Easiest Changes That Close the Paths", items=plan),
        KnownGroup(title="Changes That Wait for Proof", items=steps("done")),
        KnownGroup(title="Changes That Worked", items=steps("proven")),
        KnownGroup(title="Open Paths", items=lines("open")),
        KnownGroup(title="Paths That No Change Closes", items=lines("open", False)),
        KnownGroup(title="Closed Paths", items=lines("closed")),
        KnownGroup(title="Paths Not Checked This Time", items=lines("unchecked")),
        KnownGroup(title="Is This You?", items=maybe),
    ]
    return [g for g in groups if g.items] or [
        KnownGroup(
            title="No Path Found",
            items=[
                "No source of this scan leads a stranger to your "
                f"{', '.join(state.hide)}. A source that did not run can still show it."
            ],
        )
    ]


def _search_group(state: ScanState) -> list[KnownGroup]:
    """Searches for the user to open: these sites do not allow a tool."""
    name = resolve_name(state)
    if not name:
        return []
    city, region = state.location_city or "", state.location_state or ""
    place = ", ".join(x for x in (city, region) if x)
    exact = f'"{name}"'
    employers = dict.fromkeys(
        job.rpartition(" at ")[2]
        for r in area_records(state)
        for job in r.jobs
        if not re.search("^(property )?owner", job, re.I)
    )
    homes = {place_key(r): r for r in reversed(area_records(state)) if r.address}
    streets = [r.address.split(",")[0] for r in reversed(homes.values())]
    queries = [
        ("Google", f"{exact} {city or region}"),
        *((f"Google, with {e}", f'{exact} "{e}"') for e in list(employers)[:3]),
        *((f"Google, for {plain_case(s)}", f'"{s}"') for s in streets[:2]),
        ("LinkedIn, through Google", f"site:linkedin.com/in {exact} {city or region}"),
        ("PDF files, through Google", f"{exact} {city or region} filetype:pdf"),
    ]
    items = [
        "Open these links to see what a stranger can find about you. The sites do not "
        "allow an automatic search."
    ] + [
        f"{label}: https://www.google.com/search?{urlencode({'q': q.strip()})}"
        for label, q in queries
    ]
    slug = "-".join(re.findall(r"[a-z0-9]+", name.lower()))
    near = urlencode({"name": name} | ({"citystatezip": place} if place else {}))
    items += [
        f"TruePeopleSearch: https://www.truepeoplesearch.com/results?{near}",
        f"FastPeopleSearch: https://www.fastpeoplesearch.com/name/{slug}",
        f"Whitepages: https://www.whitepages.com/name/{quote(name.replace(' ', '-'))}",
        f"Spokeo: https://www.spokeo.com/{quote(name.replace(' ', '-'))}",
    ]
    return [KnownGroup(title="Look for Yourself", items=items)]


_FACTS_HINT = [
    "Also give facts that tell you apart from people with your name: --employer, "
    "--school, --past-place, --middle-name and --birth-year. They stay on this "
    "computer."
]


def _decide_group(state: ScanState) -> list[KnownGroup]:
    """The command that tells the next scan what is the target's."""
    open_items = [
        r for r in area_records(state) if r.confidence != Confidence.CONFIRMED
    ]
    if not open_items and not any(
        a.confidence == Confidence.POSSIBLE or _name_only(a)
        for a in state.findings_of(Account)
    ):
        return []
    parts = ["uv", "run", "eidolon"]
    for c in state.classifications:
        if c.type in ("scope", "company"):  # this is a question about a person
            return []
        parts += [f"--{c.type}", c.value]
    for flag, value in (
        ("--city", state.location_city),
        ("--state", state.location_state),
        ("--zip", state.location_zip),
        ("--authorized-by", state.authorization and state.authorization.operator),
        ("--reason", state.authorization and state.authorization.reason),
        ("--mine", "YOURS"),
        ("--not-mine", "NOT_YOURS"),
    ):
        if value:
            parts += [flag, value]
    return [
        KnownGroup(
            title="Say What Is Yours",
            items=[
                "You know which results are yours, and the program cannot. Tell it, "
                "and the next report is more exact. It remembers your answers.",
                "In an AI assistant, write for example: the first profile is mine, "
                "the second one is not, scan again.",
                "On the command line, replace YOURS and NOT_YOURS with a link or an "
                "address from this report: " + shlex.join(parts),
                *_FACTS_HINT[: not state.known.model_dump(exclude_defaults=True)],
            ],
        )
    ]


def _more_reasons(records: list[PersonRecord]) -> str:
    """The reasons that not every record in the group has."""

    def every(key: str) -> list[str]:
        return list(dict.fromkeys(x for r in records for x in r.payload.get(key, [])))

    same = [x for x in every("matches") if x not in ("name", "your area")]
    return _reason(same, every("conflicts"))


def _rough(number: int) -> str:
    """1234 -> 1,200"""
    size = 10 ** max(len(str(number)) - 2, 0)
    return f"{number // size * size:,}"


def _record_groups(state: ScanState) -> list[KnownGroup]:
    records = area_records(state)
    if not records:
        return []
    places: dict[str, list[PersonRecord]] = {}
    for r in records:
        key = place_key(r) if r.address else f"{r.register_name} {r.shows}"
        places.setdefault(key, []).append(r)
    items = []
    for same in places.values():
        jobs = "; ".join(dict.fromkeys(job for r in same for job in r.jobs))
        shown = "; ".join(
            dict.fromkeys(
                ", ".join(filter(None, (r.register_name, r.years))) for r in same
            )
        )
        sure = any(r.confidence == Confidence.CONFIRMED for r in same)
        # an entry of the same home says nothing new
        twins = _ties(*same, but={r.register_name for r in same})
        items.append(
            ". ".join(dict.fromkeys(filter(None, (plain_case(same[0].shows), jobs))))
            + f" ({shown})"
            + (" Confirmed by you." if sure else _more_reasons(same))
            + (f" It has {' and '.join(twins)}." if twins else "")
        )
    items = _first(items, MAX_ISSUES, "{} more. The results file has all")
    if any(r.confidence != Confidence.CONFIRMED for r in records):
        many = max(r.payload.get("strangers", 0) for r in records)
        items.append(
            "The name and the area match yours, but this can be another person with "
            "the same name."
            + (f" About {_rough(many)} others can fit as well." if many > 1 else "")
        )
    full = any(
        c.type == "name" and c.value.count(" ") > 1 for c in state.classifications
    )
    if len(places) > 3 and not full:
        items.append(
            "Many people here have this name. Scan again with the middle name or its "
            "first letter to remove most of them."
        )
    title = "Public Records With Your Name, in Your Area"
    return [KnownGroup(title=title, items=items)]


def _phone_groups(state: ScanState) -> list[KnownGroup]:
    items = [
        ". ".join(filter(None, (f.title, f.payload["address"])))
        + f" ({f.payload['register_name']}, {f.payload['year'] or 'no date'})"
        for f in state.generic_findings("phone_record")
    ]
    if items:
        items = _first(items, MAX_ISSUES, "{} more. The results file has all")
        items.append("A number can go to a new person, so these can be old owners.")
    items += [
        f"{f.title} (FCC, the last one in {f.payload['last']}). Callers often fake "
        "the number that they show."
        for f in state.generic_findings("phone_complaints")
    ]
    title = "Public Records With Your Phone Number"
    return [KnownGroup(title=title, items=items)] if items else []


def _malware_groups(state: ScanState) -> list[KnownGroup]:
    logs = state.generic_findings("stealer_username")
    if not logs:
        return []
    items = _first(
        [f"{f.title}: {f.payload['credential_count']} saved logins" for f in logs],
        MAX_ISSUES,
        "{} more. The results file has all",
    )
    if len(logs) >= 5:
        items.append("There can be more. The free service shows only 5 computers.")
    items.append(
        "Malware copied the saved logins of these computers, and one login has this "
        "username. The username can belong to another person. If a computer can be "
        "yours, clean it first. Then change your passwords from a clean device."
    )
    return [KnownGroup(title="Infected Computers With This Username", items=items)]


def _org_groups(state: ScanState) -> list[KnownGroup]:
    """The companies and websites of the person, then the unconfirmed ones."""
    groups = [
        KnownGroup(
            title=f"{'Website' if x.kind == 'domain' else 'Company'}: {x.value}",
            items=[f"Why it is here: {x.link}", *x.facts]
            + ([] if x.looked_up else ["NOT CHECKED, the limit for one scan"]),
        )
        for x in state.org_leads
        if x.strong
    ]
    weak = [x for x in state.org_leads if not x.strong]
    if weak:
        items = [f"{x.value}: {x.link}" for x in weak[:MAX_ISSUES]]
        if len(weak) > MAX_ISSUES:
            items.append(f"The JSON file lists the other {len(weak) - MAX_ISSUES}.")
        items.append(
            "These can belong to someone else, so the scan did not look them up. "
            'To look one up, scan again with --org "NAME".'
        )
        title = "Possible Companies and Websites, Not Confirmed"
        groups.append(KnownGroup(title=title, items=items))
    return groups


def _active_tools(state: ScanState) -> list[str]:
    return [
        n
        for n in ("Nmap", "Nikto", "OpenVAS")
        if any(r.startswith(n) for r in state.results)
    ]


def _traffic(state: ScanState) -> str:
    if active := _active_tools(state):
        return f"Active scan: {', '.join(active)} sent traffic to the hosts."
    return "Passive lookup: this scan sent no traffic to the hosts."


def _staff_groups(state: ScanState) -> list[KnownGroup]:
    """What is leaked of each person, and the result of the personal scan."""
    address = {n: a.value for a in state.assets if a.kind == "address" for n in a.names}
    online = {a.value for a in state.assets if a.state == "active"}
    people: dict[str, list[StaffLeak]] = {}
    for leak in sorted(state.findings_of(StaffLeak), key=lambda f: bool(f.breach)):
        people.setdefault(leak.login, []).append(leak)
    scans = {s.email: s for s in state.staff}
    groups, others = [], []
    for login, leaks in people.items():
        items = []
        for f in leaks:
            if f.breach:
                continue
            ours = [s for s in f.sites if s in online or s in address]
            where = [f"{s} ({address[s]})" if s in address else s for s in ours]
            sites = ", ".join(where + [s for s in f.sites if s not in ours])
            computer = f"the computer {f.computer_name}"
            facts = [
                f"{f.malware_family or 'Malware'} on "
                f"{computer if f.computer_name else 'a computer'} stole the login",
                f"for {sites}" if sites else "",
                f"on {f.date}" if f.date else "",
            ]
            items.append(" ".join(x for x in facts if x))
        if breaches := sorted({f.breach for f in leaks if f.breach}):
            items.append(f"In {_count(len(breaches), 'breach', 'breaches')}: ")
            items[-1] += ", ".join(_first(breaches, 10, "{} more"))
        if scan := scans.get(login):
            score = f"{scan.risk_score}/100 {scan.risk_level}".strip()
            items.append(f"Personal scan {scan.scan_id}: risk {score}")
            items += [
                f"The personal report says: {risk}" for risk in scan.top_risks[:3]
            ]
        if scan or not leaks[0].breach:
            groups.append(KnownGroup(title=f"Staff: {login}", items=items))
        else:
            others.append(f"{login}: {items[0]}")
    if others:
        items = _first(others, MAX_ISSUES, "The JSON file lists {} more.")
        groups.append(KnownGroup(title="Other Staff in Breaches", items=items))
    return groups


def _scope_group(state: ScanState) -> list[KnownGroup]:
    """The hosts that the user can approve for an active test."""
    hosts = [
        a.names[0] if a.names else a.value
        for a in state.assets
        if a.kind == "address" and a.owner != "provider" and a.state == "active"
    ]
    if not hosts or _active_tools(state):
        return []
    items = [
        "This scan read public records only. To prove a weak point, let Nmap and "
        "Nikto test the hosts. Copy scope.example.toml to scope.toml, and write in it "
        "only the hosts that you have permission to test. The company that rents you "
        "the server must permit it too.",
        f"The hosts that this scan found: hosts = {json.dumps(hosts[:MAX_ISSUES])}",
        "Then add to the same command: --scope scope.toml",
    ]
    return [KnownGroup(title="Test Your Own Hosts", items=items)]


def _count(number: int, one: str, many: str = "") -> str:
    return f"{number} {one if number == 1 else many or one + 's'}"


def _weak_points(state: ScanState) -> list[KnownGroup]:
    """One group per weak point, with every place that has it, the worst first."""
    names = {a.value: a.names for a in state.assets if a.kind == "address"}
    same: dict[tuple[str, str], list[HostIssue]] = {}
    for i in state.findings_of(HostIssue):
        same.setdefault((i.title, i.solution), []).append(i)
    order = list(Severity)
    groups = []
    for (title, solution), issues in sorted(
        same.items(), key=lambda x: order.index(x[1][0].severity)
    ):
        where = [
            f"{i.ip} ({', '.join(names.get(i.ip) or ['no name'])})" if i.port else i.ip
            for i in issues
        ]
        items = [f"Where: {', '.join(where)}"]
        items += [f"What to do: {solution}"] if solution else []
        items.append(f"How we know: {', '.join(sorted({i.location for i in issues}))}")
        level = issues[0].severity.value.capitalize()
        groups.append(KnownGroup(title=f"{level}: {title.rstrip('.')}", items=items))
    return groups


def _age(asset: Asset, compared: bool) -> str:
    """When we saw an asset, if that says more than "today"."""
    if asset.state != "active":
        seen = f"{asset.last_seen:%Y-%m-%d}" if asset.last_seen else "never"
        why = "" if asset.state == "gone" else ", and this scan could not check it"
        return f"last seen {seen}{why}"
    first, last = asset.first_seen, asset.last_seen
    if compared and first == last:
        return "NEW"
    old = first and last and first.date() < last.date()
    return f"online since {first:%Y-%m-%d} or before" if old else ""


def _asset_lines(assets: list[Asset], compared: bool) -> list[str]:
    """One line per proof, with every asset that has the same proof."""
    lines: dict[str, list[str]] = {}
    for a in assets:
        why = f"under {a.names[0]}" if a.kind == "name" else "; ".join(a.evidence)
        age = _age(a, compared)
        lines.setdefault(why, []).append(f"{a.value} ({age})" if age else a.value)
    return [
        # a host name keeps its small letter
        f"{why if '.' in why.split()[0] else why[0].upper() + why[1:]}: "
        f"{', '.join(values)}"
        for why, values in lines.items()
    ]


def _asset_groups(state: ScanState) -> list[KnownGroup]:
    """The inventory of a company, with the proof for each asset."""
    compared = bool(state.diff and state.diff.compared)
    here = [a for a in state.assets if a.state != "gone"]
    mine = [a for a in here if a.owner == "company"]
    unclear = [a for a in here if a.owner == "unclear"]
    groups = [
        ("Your Domains", [a for a in mine if a.kind == "domain"], ""),
        ("Your Host Names", [a for a in mine if a.kind == "name"], ""),
        ("Your Addresses", [a for a in mine if a.kind == "address"], ""),
        (
            "Is This Domain Yours?",
            [a for a in unclear if a.kind == "domain"],
            "One sign is not a proof, so the scan did not search these. Add a domain "
            "that is yours with --domain, and remove the others with --not-mine.",
        ),
        (
            "Addresses That You Use, Owner Not Proven",
            [a for a in unclear if a.kind == "address"],
            "Your names point to these. We checked them, but only you know if you "
            "run the server.",
        ),
        (
            "Addresses of Your Providers",
            [a for a in here if a.owner == "provider"],
            "You share these with other customers, so we did not look for weak points "
            "on them.",
        ),
        ("Not Online Any More", [a for a in state.assets if a.state == "gone"], ""),
    ]
    return [
        KnownGroup(
            title=title,
            items=[
                *([intro] if intro else []),
                *_first(
                    _asset_lines(assets, compared),
                    MAX_ISSUES,
                    "The JSON file lists {} more.",
                ),
            ],
        )
        for title, assets, intro in groups
        if assets
    ]


def _build_coverage(state: ScanState, findings: list[Finding]) -> Coverage | None:
    """Where we looked: one row per ran source, from the SourceResult envelopes
    plus finding-level detail lines. Skipped sources are listed explicitly so
    a missing key never reads as "checked, nothing found"."""
    rows: list[CoverageRow] = []
    skipped: list[CoverageRow] = []
    order = [n for n in _SOURCE_ORDER if n in state.results]
    order += sorted(n for n in state.results if n not in _SOURCE_ORDER)
    for name in order:
        sr = state.results[name]
        label = _SOURCE_LABELS.get(name, name)
        if sr.status == "skipped":
            skipped.append(
                CoverageRow(label=label, summary=str(sr.detail or "not checked"))
            )
            continue
        if sr.status == "error":
            skipped.append(CoverageRow(label=label, summary=state.failure(name)))
            continue
        found = sr.summary or "nothing found"
        summary = " - ".join(x for x in (found, sr.detail) if x)
        row = CoverageRow(label=label, summary=summary)
        row.subitems = _confidence_note(name, findings) + _coverage_subitems(
            name, findings
        )
        rows.append(row)

    follow_ups = _follow_up_lines(state)

    if not (rows or skipped or follow_ups):
        return None
    return Coverage(rows=rows, skipped=skipped, follow_ups=follow_ups)


def _broker_line(b: BrokerExposure) -> str:
    people = []
    for r in b.records[:5]:
        facts = [r.name, f"age {r.age}" if r.age else "", "; ".join(r.addresses)]
        if r.relatives:
            facts.append(f"relatives: {', '.join(r.relatives)}")
        people.append(", ".join(f for f in facts if f))
    note = f" ({len(b.records)} different records)" if len(b.records) > 1 else ""
    ties = f" ({', '.join(_ties(b))})" if _ties(b) else ""
    return f"{b.broker}{note}: {' | '.join(people) or ', '.join(b.data_points)}{ties}"


def _coverage_subitems(name: str, findings: list[Finding]) -> list[str]:
    """Detail lines under a coverage row, from findings."""
    if name == "paste":
        out: list[str] = []
        for f in findings:
            if not isinstance(f, Paste):
                continue
            count_note = (
                f" — {f.credential_count} addresses" if f.credential_count else ""
            )
            out.append(f"[{f.paste_id}]({f.url}) ({f.date}){count_note}")
        return out
    if name == "stealer":
        return [
            f"{f.malware_family} on `{f.computer_name}` ({f.date_compromised}) — "
            f"{f.credential_count} credentials stolen"
            for f in findings
            if isinstance(f, InfostealerLog)
        ]
    if name == "broker_scan":
        return [_broker_line(b) for b in findings if isinstance(b, BrokerExposure)]
    if name == "gravatar":
        return [
            f"{k}: {v}"
            for f in findings
            if f.dedup_key == "account:gravatar"
            for k, v in (f.payload.get("profile") or {}).items()
            if k != "image"
        ]
    if name == "public_records":
        courts = [c for c in findings if isinstance(c, CourtRecord)]
        corps = [
            c
            for c in findings
            if isinstance(c, CorporateRecord) and c.provenance.source == name
        ]
        out = []
        out += [
            f"{c.case_name} — {c.court}, filed {c.date_filed} " f"[{c.nature_of_suit}]"
            for c in courts
        ][:3]
        out += [
            f"{r.role.title()} at **{r.company_name}** ({r.jurisdiction}, {r.status})"
            for r in corps
        ][:3]
        return out
    return []


def _confidence_note(name: str, findings: list[Finding]) -> list[str]:
    """Data-driven caveat: if every finding a source produced is UNVERIFIED, say
    so once, here — derived from Finding.confidence rather than hardcoded per
    source, so a new source inherits the honesty automatically."""
    mine = [f for f in findings if f.provenance.source == name]
    if mine and all(f.confidence == Confidence.UNVERIFIED for f in mine):
        return [
            "_unverified — same name/handle is not the same person; "
            "excluded from the risk score_"
        ]
    return []


def _follow_up_lines(state: ScanState) -> list[str]:
    """Correlation pivot summaries, from the typed CorrelationRun records
    (run-level facts — the pivots' findings already live in state.findings)."""
    kind_labels = {
        "username": "Username",
        "name": "Name",
        "ip": "IP",
        "phone": "Phone",
        "email": "Email",
    }
    out: list[str] = []
    for run in state.correlation_runs:
        if run.status != "ok" or not run.summary:
            continue
        label = kind_labels.get(run.pivot_type, run.pivot_type.title())
        out.append(f"**{label} `{run.value}` ({run.source})** — {run.summary}")
    return out


def _load_egress_profile() -> dict:
    """Static per-source egress exposure profile (OPSEC.5)."""
    try:
        profile = load_data("egress_profile.json")
        return profile if isinstance(profile, dict) else {}
    except Exception:
        return {}


def _build_appendix(state: ScanState) -> ReportAppendix | None:
    """Evidence + egress + run-health appendix (EVIDENCE.2 / OPSEC.5 /
    RESILIENCE.4). Operator reference only — derived from the stamped
    Provenance on each ran SourceResult, never from raw results."""
    evidence: list[EvidenceRow] = []
    egress_rows: list[EgressRow] = []
    profile = _load_egress_profile()
    counts = {"ok": 0, "skipped": 0, "error": 0}
    times: list[datetime] = []

    order = [n for n in _SOURCE_ORDER if n in state.results]
    order += sorted(n for n in state.results if n not in _SOURCE_ORDER)

    for name in order:
        sr = state.results[name]
        counts[sr.status] = counts.get(sr.status, 0) + 1
        ev = sr.evidence
        if ev is None:
            continue
        if ev.retrieved_at is not None:
            times.append(ev.retrieved_at)
        p = profile.get(sr.name, {})
        third_party = bool(p.get("third_party", True))
        # a tool with its own network code does not report its hosts
        unknown = third_party and sr.status != "skipped"
        evidence.append(
            EvidenceRow(
                source=name,
                tool_version=ev.tool_version,
                source_host=ev.source_host or ("hosts not recorded" if unknown else ""),
                latency_ms=ev.latency_ms,
                response_sha256=ev.response_sha256,
                egress_proxied=ev.egress_proxied,
            )
        )
        egress_rows.append(
            EgressRow(
                source=name,
                logs_api_key=bool(p.get("logs_api_key", True)),
                logs_source_ip=bool(p.get("logs_source_ip", True)),
                third_party=third_party,
                proxied=ev.egress_proxied,
            )
        )

    if not evidence and not egress_rows:
        return None

    wall_ms = 0
    if len(times) >= 2:
        wall_ms = int((max(times) - min(times)).total_seconds() * 1000)
    health = RunHealth(
        ok=counts["ok"],
        skipped=counts["skipped"],
        error=counts["error"],
        wall_time_ms=wall_ms,
    )
    return ReportAppendix(
        evidence=evidence,
        egress=egress_rows,
        selectors=_build_selectors(state, list(state.findings)),
        run_health=health,
    )


# ── The model builder ─────────────────────────────────────────────────────────


def build_report_model(state: ScanState, *, results_json_path: str = "") -> ReportModel:
    """Derive the full report content from one scan state."""
    # analysis_result can be AnalysisResult model or dict (backward compat)
    ar = state.analysis_result
    if ar is None:
        analysis = {}
    elif isinstance(ar, dict):
        analysis = ar
    else:
        analysis = ar.model_dump()
    known: dict[str, list[str]] = analysis.get("what_is_known", {}) or {}
    remediation: dict[str, list[str]] = analysis.get("remediation", {}) or {}
    findings = list(state.findings)

    primary = state.classifications[0] if state.classifications else None
    model = ReportModel(
        header=ReportHeader(
            generated=f"{datetime.now():%B %-d, %Y}",
            run_id=state.run_id,
            target=primary.value if primary else "unknown",
            confidence_summary=_confidence_summary(findings),
            score_basis=_score_basis(state, analysis.get("overall_risk_score")),
            score_warning=_score_warning(state),
            authorized_by=state.authorization.operator if state.authorization else "",
            authorization_reason=(
                state.authorization.reason if state.authorization else ""
            ),
            risk_score=analysis.get("overall_risk_score"),
            risk_level=str(analysis.get("overall_risk_level", "")).upper(),
            results_json_path=results_json_path,
        ),
        locked=_build_locked(state),
        summary_narrative=str(analysis.get("identity_summary", "")),
        known_groups=[
            KnownGroup(
                title=title,
                items=(
                    [", ".join(known[key])]
                    if key == "platforms_with_accounts"
                    else _first(known[key], 25, "{} more. The results file has all")
                ),
            )
            for key, title in _KNOWN_GROUPS
            if known.get(key)
        ]
        + _link_groups(state)
        + _record_groups(state)
        + _phone_groups(state)
        + _malware_groups(state)
        + _candidate_groups(state)
        + _org_groups(state),
        unanswered=_unanswered(state),
        closing=_closing_groups(state),
        next_scan=_decide_group(state) + _search_group(state),
        dossier=_build_dossier(findings),
        top_risks=[str(r) for r in (analysis.get("top_risks") or [])],
        threat=_build_threat(state),
        training_pile=_build_training_pile(state),
        actions=_build_actions(analysis),
        remediation_groups=[
            RemediationGroup(
                title=title, items=[_rem_item(i) for i in (remediation.get(key) or [])]
            )
            for key, title in _REMEDIATION_GROUPS
            if remediation.get(key)
        ],
        bazzell=_build_bazzell(findings),
        no_action_items=[
            _rem_item(i) for i in (remediation.get("no_action_available") or [])
        ],
        changes=_build_changes(state),
        coverage=_build_coverage(state, findings),
        appendix=_build_appendix(state),
    )
    if model.summary_narrative and model.remediation_groups:
        first = model.remediation_groups[0].title
        model.summary_narrative += f' The first thing to do: see "{first}" below.'
    if primary and primary.type == "scope":
        model.header.title = "Host Exposure Report"
        model.known_title = "Hosts and Possible Vulnerabilities"
        model.summary_narrative = f"{_traffic(state)} {HOSTS_INTRO}"
        model.next_scan = []
        model.known_groups = _host_groups(state)
    if primary and primary.type == "company":
        kinds = Counter(
            a.kind for a in state.assets if a.owner == "company" and a.state == "active"
        )
        counts = [
            _count(kinds["domain"], "domain"),
            _count(kinds["name"], "host name"),
            _count(kinds["address"], "address", "addresses"),
        ]
        points = _weak_points(state)
        leaked = {f.login for f in state.findings_of(StaffLeak)}
        model.header.title = "Company Exposure Report"
        model.known_title = "What You Have Online"
        model.summary_narrative = (
            f"{primary.value} has {counts[0]}, {counts[1]} and {counts[2]} online, "
            f"with {_count(len(points), 'type')} of weak point. "
            + (f"The leaked data has {len(leaked)} of your staff. " if leaked else "")
            + f"{_traffic(state)} "
            f"{HOSTS_INTRO}"
        )
        model.next_scan = _scope_group(state)
        model.known_groups = (
            points
            + _staff_groups(state)
            + _asset_groups(state)
            + _host_groups(state, issues_by_host=False)
        )
    return model
