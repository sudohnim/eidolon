"""The content of a report, from the state of one scan."""

from __future__ import annotations

import re
import shlex
from datetime import datetime
from typing import Iterable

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
from eidolon.core.state import ScanState, WhatIsKnown
from eidolon.pipeline.closing import no_way
from eidolon.pipeline.look import places_to_look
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
    TRAINING_PILE_INTRO,
    _clean_cred_address,
    _clean_cred_hash,
    _clean_cred_username,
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
            f"Criminals share {counted(n, 'record')} with your email, from "
            f"{counted(len(groups), 'leak')}. We hide the passwords here, and no file "
            "has them. To see them, ask your AI assistant to scan, then to reveal the "
            "credentials."
        ),
        groups=groups,
    )


def _first(items: Iterable[object], count: int, rest: str) -> list[str]:
    """The first items, then one line with the number of the others."""
    shown = [str(i) for i in items]
    more = len(shown) - count
    # one hidden item needs as much space as the line that counts it
    return shown if more < 2 else [*shown[:count], rest.format(more)]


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
            shown = ", ".join(_first(known, 10, "and {} more"))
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


MAX_ISSUES = 25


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
        f"{label} {_quoted(profile[key])}"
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


def _quoted(text: object) -> str:
    """The words of a stranger. The marks show where they start and end."""
    return '"' + str(text)[:80].replace('"', "'") + '"'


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
    # a username has no space, and a name that was searched has one
    by_username = [a for a in accounts + others if " " not in a.selector]
    if len(people := _people(by_username)) > 2:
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

    groups = {
        title: [line(x) for x in state.leaks if x.status == s]
        for s, title in _STATUS.items()
    }
    groups["Your Private Facts"] = list(filter(None, [no_way(state)]))
    return [KnownGroup(title=t, items=items) for t, items in groups.items() if items]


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
            warning=state.warning,
            generated=f"{datetime.now():%B %-d, %Y}",
            target=primary.value if primary else "unknown",
            progress=progress(state.leaks) if state.leaks else "",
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
                    else _first(items, 25, "{} more. The results file has all")
                ),
            )
            for title, items in _titled(analysis.what_is_known)
        ]
        + _link_groups(state)
        + _record_groups(state)
        + _phone_groups(state)
        + _malware_groups(state)
        + _candidate_groups(state)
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
