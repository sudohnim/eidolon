"""Results that name the same employer belong to one person.

This does not prove that the person is the target. As with a shared picture,
the proof for one of them counts for the others, up to "probable".
"""

import re

from eidolon.core.findings import Account, Confidence, PersonRecord, confidence_rank
from eidolon.core.state import ScanState
from eidolon.sources.ny_corporations import _words

_LEGAL = frozenset("inc llc llp ltd corp corporation co company plc the of".split())
#: these say nothing about who the person is
_COMMON = re.compile(
    r"(self|not|un)( ?employed)?|none|n a|na|retired|start ?up|student|homemaker|"
    r"freelancer?|consultant|consulting|contractor|owner|business|various|"
    r"information requested.*|requested|refused|private|state new york|"
    r"(city|state|university)( new york)?|us government|government"
)


def _plain(text: str) -> str:
    return " ".join(w for w in _words(text) if w not in _LEGAL)


def _employer(text: str) -> str:
    """The words that identify the employer, or "" if many people share it."""
    name = _plain(text)
    return "" if len(name) < 4 or _COMMON.fullmatch(name) else name


def _text(account: Account) -> str:
    """The words on the profile, without links and images."""
    profile = account.payload.get("profile") or {}
    shown = " | ".join(
        str(v) for v in profile.values() if not re.match(r"https?:", str(v))
    )
    return f" {_plain(shown)} "


def employer_node(state: ScanState) -> ScanState:
    """Mark the results that name the same employer."""
    named: list[tuple[int, str, str]] = []
    results: dict[int, Account | PersonRecord] = {}
    records = [
        r
        for r in state.findings_of(PersonRecord)
        if r.confidence != Confidence.UNVERIFIED
    ]
    for r in records:
        for job in r.jobs:
            role, _, shown = job.rpartition(" at ")
            if role and (key := _employer(shown)):
                named.append((id(r), key, shown))
                results[id(r)] = r
    for a in state.findings_of(Account):
        if a.payload.get("other_person"):
            continue
        text = _text(a)
        for key, shown in {(k, s) for _, k, s in named if f" {k} " in text}:
            named.append((id(a), key, shown))
            results[id(a)] = a

    updates = {}
    for one, result in results.items():
        keys = {k: s for i, k, s in named if i == one}
        others = [results[i] for i, k, _ in named if k in keys and i != one]
        if not others:
            continue
        best = max((o.confidence for o in others), key=confidence_rank)
        lifted = min(best, Confidence.PROBABLE, key=confidence_rank)
        shared = {k for i, k, _ in named if i != one}
        updates[one] = result.model_copy(
            update={
                "confidence": max(result.confidence, lifted, key=confidence_rank),
                "payload": {
                    **result.payload,
                    "same_employer": sorted(s for k, s in keys.items() if k in shared),
                    "same_employer_as": sorted(
                        {
                            o.platform if isinstance(o, Account) else o.register_name
                            for o in others
                        }
                    ),
                },
            }
        )
    findings = [updates.get(id(f), f) for f in state.findings]
    return state.model_copy(update={"findings": findings}) if updates else state
