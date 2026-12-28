"""The part of a report about accounts: what each one shows, and whose it can be."""

from __future__ import annotations

import re
from typing import Iterable

from eidolon.core.findings import Account, Confidence, Finding, confidence_rank
from eidolon.core.state import ScanState
from eidolon.report.sections import KnownGroup
from eidolon.report.text import MAX_ISSUES, first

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
    return reason(
        finding.payload.get("matches", []), finding.payload.get("conflicts", [])
    )


def reason(matches: list[str], conflicts: list[str]) -> str:
    same, other = ", ".join(matches), ", ".join(conflicts)
    return f" Matches you: {same}." * bool(same) + f" Differs: {other}." * bool(other)


def ties(*findings: Finding, but: Iterable[str] = ()) -> list[str]:
    """The other results of the same person, and what ties them together."""
    found: dict[str, set[str]] = {}
    for f in findings:
        for kind, labels in f.payload.get("same_as", {}).items():
            found.setdefault(kind, set()).update(set(labels) - set(but))
    return [
        (
            f"a link with {', '.join(sorted(labels))}"
            if kind == "link"
            else f"the same {kind} as {', '.join(sorted(labels))}"
        )
        for kind, labels in found.items()
        if labels
    ]


def name_only(a: Account) -> bool:
    return (
        a.confidence == Confidence.UNVERIFIED
        and a.payload.get("matches") == ["name"]
        and not a.payload.get("other_person")
    )


def clues(a: Account) -> str:
    profile = a.payload.get("profile") or {}
    shows = [
        f"{label} {_quoted(profile[key])}"
        for key, label in _CLUES
        if not _NO_CLUE.fullmatch(str(profile.get(key) or "").strip())
        and "is on Facebook" not in str(profile[key])
        # a name that only repeats the username says nothing
        and str(profile[key]).lower() != a.selector.lower()
    ]
    year = re.search(r"\b(19|20)\d\d\b", str(profile.get("created_at")))
    shows += ties(a)
    if not shows:
        return ""
    shown = " and ".join(filter(None, (", ".join(shows[:-1]), shows[-1])))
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


def candidate_groups(state: ScanState) -> list[KnownGroup]:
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
    names = [a for a in accounts if name_only(a)]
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
        "Another person with your name can own these. If one is yours, tell the "
        "next scan.",
        *first(lines, MAX_ISSUES, "{} more. The results file has all"),
    ]


def _account_items(accounts: list[Account]) -> list[str]:
    shown = [a for a in accounts if clues(a)][:MAX_ISSUES]
    items = [clues(a) for a in shown]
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
