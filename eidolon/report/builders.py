"""The content of a report, from the state of one scan."""

from __future__ import annotations

import re
import shlex
from datetime import datetime

from eidolon.analysis.facts import area_records, place_key, plain_case
from eidolon.core.findings import (
    Account,
    Confidence,
    Credential,
    Finding,
    PersonRecord,
    confidence_rank,
)
from eidolon.core.leaks import Leak, progress
from eidolon.core.optout import SHOWN
from eidolon.core.people import hint, requests_of
from eidolon.core.playbooks import playbook_of
from eidolon.core.state import ScanState, WhatIsKnown
from eidolon.pipeline.closing import no_way
from eidolon.pipeline.leaks.common import some
from eidolon.pipeline.look import places_to_look
from eidolon.report.accounts import candidate_groups, name_only, reason, ties
from eidolon.report.sections import (
    Changes,
    Dossier,
    DossierGroup,
    DossierRecord,
    KnownGroup,
    LockedRow,
    LockedSources,
    ReportHeader,
    ReportModel,
    TrainingPile,
    WebProperty,
)
from eidolon.report.text import (
    LOCKED_INTRO,
    MAX_ISSUES,
    TRAINING_PILE_INTRO,
    clean_cred_address,
    clean_cred_hash,
    clean_cred_username,
    first,
)
from eidolon.sources.registry import LABELS
from eidolon.utils import counted

# ── Section builders (each returns None when the section has no content) ─────


def _build_dossier(findings: list[Finding]) -> Dossier | None:
    """The leaked-credentials dossier, grouped by source breach.

    The reveal path is ``DossierRecord.display()`` - nothing else reads the
    SecretStr. Values are cleaned at build time (display cleaning is content
    derivation); the plaintext surfaces only at render time.
    """
    by_db: dict[str, list[DossierRecord]] = {}
    for f in findings:
        if not isinstance(f, Credential):
            continue
        raw_hash, algo = (
            clean_cred_hash(f.password_hash) if f.password_hash else ("", "")
        )
        if raw_hash == "********":
            algo = f.hash_algo
        record = DossierRecord(
            username=clean_cred_username(f.username),
            password=f.password,
            password_hash=raw_hash,
            hash_algo=algo,
            address=clean_cred_address(f.address),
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
            f"Criminals share {counted(n, 'record')} with your email, from "
            f"{counted(len(groups), 'leak')}. We hide the passwords here, and no file "
            "has them. To see them, ask your AI assistant to scan, then to reveal the "
            "credentials."
        ),
        groups=groups,
    )


def _build_training_pile(state: ScanState) -> TrainingPile | None:
    props = state.generic_findings("web_presence")
    if not props:
        return None
    total = sum(int(f.payload.get("capture_count", 0) or 0) for f in props)
    index_id = str((props[0].payload.get("index_id") if props[0].payload else "") or "")
    return TrainingPile(
        intro=TRAINING_PILE_INTRO,
        headline=f"{counted(len(props), 'site or profile', 'sites or profiles')}, "
        f"{counted(total, 'saved page')}:",
        index_id=index_id,
        properties=[
            WebProperty(
                target=str(f.payload.get("target", "")),
                capture_count=int(f.payload.get("capture_count", 0) or 0),
                sample_url=str(f.payload.get("sample_url", "")),
            )
            for f in props
        ],
    )


def _no_answer(state: ScanState) -> str:
    """A search that failed shows no leak, which is not good news."""
    failed = [
        LABELS.get(name, name)
        for name, r in state.results.items()
        if r.status == "error" and name not in state.carried
    ]
    if not failed:
        return ""
    return f"There can be more leaks. These gave no answer: {', '.join(failed)}."


def _unanswered(state: ScanState) -> list[str]:
    """Searches with no full answer; a missing key is in its own section."""
    items = []
    for name, r in state.results.items():
        label = LABELS.get(name, name)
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
    for lead, reason in state.failed_leads().items():
        source, _, value = lead.partition(" for ")
        text = f"{LABELS.get(source, source)}: no answer for {value}"
        items.append(text + (f" ({reason})" if reason else ""))
    if items:
        items.append("No answer does not mean that there is nothing. Scan again later.")
    return items


def _receivers(state: ScanState) -> list[str]:
    """The hosts that got data of the person. A timeout is no proof of the opposite."""
    hosts: dict[str, set[str]] = {}
    for name, r in state.results.items():
        if r.sent:
            hosts.setdefault(name, set()).update(
                (r.evidence.source_host if r.evidence else "").split(", ")
            )
    for run in state.correlation_runs:
        if run.sent:
            hosts.setdefault(run.source, set()).update(run.source_host.split(", "))
    order = list(LABELS)
    items = []
    for name in sorted(hosts, key=lambda x: order.index(x) if x in order else 999):
        known = sorted(hosts[name] - {""})
        if known != ["offline"]:
            shown = ", ".join(first(known, 10, "and {} more"))
            items.append(f"{LABELS.get(name, name)}: {shown or 'hosts not recorded'}")
    if items:
        items.append(
            "Each one got only the identifier that it searched for. The hosts of the "
            "profile pictures, and the sites that Maigret and Blackbird check, are "
            "not in this list."
        )
    return items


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
        LockedRow(
            label=source,
            summary=re.sub(
                r"SKIPPED\. (\S+) is not set\. (.*)", r"\2 (key name: \1)", how
            ).replace("SKIPPED. ", ""),
        )
        for source, how in state.locked_sources()
    ]
    return LockedSources(intro=LOCKED_INTRO, rows=rows) if rows else None


def unsearched(state: ScanState) -> list[str]:
    """Each search that needs a key, and each one with no full answer."""
    locked = _build_locked(state)
    rows = [f"{x.label}: {x.summary}" for x in locked.rows] if locked else []
    return rows + _unanswered(state)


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
        source = LABELS.get(f.provenance.source, f.provenance.source)
        grouped.setdefault(f.title, []).append(f"{source}, {f.confidence.value}")
    items = [f"{title} ({'; '.join(why)})" for title, why in grouped.items()]
    if not items:
        return []
    return [KnownGroup(title="Other Names and Emails", items=items[:MAX_ISSUES])]


_STATUS = {
    "open": "Open Leaks, the Easiest Fix First",
    "undecided": "Is This You?",
    "unchecked": "Not Checked This Time",
    "done": "Changes That Wait for Proof",
    "accepted": "Changes That You Do Not Want",
    "closed": "Closed Leaks",
}


def _closing_groups(state: ScanState) -> list[KnownGroup]:
    """The list of the leaks, with the change for each one that is open."""

    def line(leak: Leak) -> str:
        fix, link = leak.fix, leak.fix.inputs.get("form") or leak.fix.inputs.get("page")
        parts = [leak.leak + " (it is back)" * leak.back]
        if leak.status == "open":
            parts += [leak.harm, f"Fix: {fix.title}", fix.how]
        elif leak.status == "done":
            parts.append(f"Look again on {leak.check_on}" * bool(leak.check_on))
        elif leak.status == "undecided":
            link = next((p.url for p in leak.proof if p.url), "")
        text = ". ".join(filter(None, parts))
        return f"{text}: {link}" if link and leak.status != "closed" else text

    groups = {"Pages on People-Search Sites": _pages(state)}
    groups |= {
        title: [line(x) for x in state.leaks if x.status == s]
        for s, title in _STATUS.items()
    }
    groups["Your Private Facts"] = list(filter(None, [no_way(state)]))
    return [KnownGroup(title=t, items=items) for t, items in groups.items() if items]


def _pages(state: ScanState) -> list[str]:
    """How many pages are in each state, and on which sites."""
    sites: dict[str, list[str]] = {}
    for page in requests_of(state):
        playbook = playbook_of(page.site)
        name = playbook.name if playbook else page.site
        sites.setdefault(page.shown, []).append(name)
    if not sites:
        return []
    return [
        f"{word.capitalize()}: {len(sites[word])} ({some(sites[word], 10)})"
        for word in SHOWN
        if word in sites
    ] + [f"For the next step, run: eidolon optout{hint(state.person)}"]


def _missing_group(state: ScanState) -> list[KnownGroup]:
    """The identifiers that this scan did not have."""
    given = {c.type for c in state.classifications}
    items = [
        "Add your email address (--email). Without it, we cannot find leaked passwords."
    ] * ("email" not in given) + [
        "Add your name and state (--name, --state). Without them, we can miss public "
        "records and people-search sites."
    ] * (
        not given & {"name", "org"}
    )
    return [KnownGroup(title="Add What Is Missing", items=items)] * bool(items)


def _search_group(state: ScanState) -> list[KnownGroup]:
    links = [f"{label}: {url}" for label, url in places_to_look(state).items()]
    intro = (
        "Open these links to see what a stranger can find about you. The sites do not "
        "allow an automatic search."
    )
    return [KnownGroup(title="Look for Yourself", items=[intro, *links])] * bool(links)


_FACTS_HINT = [
    "Also give facts that tell you apart from people with your name: --employer, "
    "--school, --past-place, --relative, --middle-name and --birth-date. They stay "
    "on this computer."
]


def _decide_group(state: ScanState) -> list[KnownGroup]:
    """The command that tells the next scan what is the target's."""
    open_items = [
        r for r in area_records(state) if r.confidence != Confidence.CONFIRMED
    ]
    if not open_items and not any(
        a.confidence == Confidence.POSSIBLE or name_only(a)
        for a in state.findings_of(Account)
    ):
        return []
    parts = ["uv", "run", "eidolon"]
    for c in state.classifications:
        parts += [f"--{c.type}", c.value]
    for flag, value in (
        ("--city", state.location_city),
        ("--state", state.location_state),
        ("--zip", state.location_zip),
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

    same = [x for x in every("matches") if x not in ("name", "same area")]
    return reason(same, every("conflicts"))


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
        twins = ties(*same, but={r.register_name for r in same})
        items.append(
            ". ".join(dict.fromkeys(filter(None, (plain_case(same[0].shows), jobs))))
            + f" ({shown})"
            + (" Confirmed by you." if sure else _more_reasons(same))
            + (f" It has {' and '.join(twins)}." if twins else "")
        )
    items = first(items, MAX_ISSUES, "{} more. The results file has all")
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
        items = first(items, MAX_ISSUES, "{} more. The results file has all")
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
    items = first(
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
            + (
                []
                if x.looked_up or x.kind == "domain"
                else ["NOT CHECKED, the limit for one scan"]
            ),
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
            'To look up a company, scan again with --org "NAME".'
        )
        title = "Possible Companies and Websites, Not Confirmed"
        groups.append(KnownGroup(title=title, items=items))
    return groups


# ── The model builder ─────────────────────────────────────────────────────────


def _titled(groups: WhatIsKnown) -> list[tuple[str, list[str]]]:
    """The title and the items of each group that has items."""
    return [
        (field.title or name, getattr(groups, name))
        for name, field in type(groups).model_fields.items()
        if getattr(groups, name)
    ]


def build_report_model(state: ScanState) -> ReportModel:
    """Derive the full report content from one scan state."""
    analysis = state.analysis_result
    findings = list(state.findings)

    primary = state.classifications[0] if state.classifications else None
    model = ReportModel(
        header=ReportHeader(
            generated=f"{datetime.now():%B %-d, %Y}",
            target=primary.value if primary else "unknown",
            progress=progress(state.leaks),
            no_answer=_no_answer(state),
        ),
        locked=_build_locked(state),
        summary=analysis.identity_summary,
        known_groups=[
            KnownGroup(
                title=title,
                items=(
                    [", ".join(items)]
                    if items is analysis.what_is_known.platforms_with_accounts
                    else first(items, 25, "{} more. The results file has all")
                ),
            )
            for title, items in _titled(analysis.what_is_known)
        ]
        + _link_groups(state)
        + _record_groups(state)
        + _phone_groups(state)
        + _malware_groups(state)
        + candidate_groups(state)
        + _org_groups(state),
        unanswered=_unanswered(state),
        receivers=_receivers(state),
        closing=_closing_groups(state),
        next_scan=(_decide_group(state) + _missing_group(state) + _search_group(state)),
        dossier=_build_dossier(findings),
        top_risks=analysis.top_risks,
        training_pile=_build_training_pile(state),
        changes=_build_changes(state),
    )
    if model.summary and state.leaks and state.leaks[0].status == "open":
        model.summary += f" The first thing to do: {state.leaks[0].fix.title}."
    return model
