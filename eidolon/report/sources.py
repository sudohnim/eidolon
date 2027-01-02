"""What the sources of a scan did: which gave no answer, and which got data."""

from __future__ import annotations

import re

from eidolon.core.pages import SOURCE
from eidolon.core.state import ScanState
from eidolon.sources.registry import LABELS


def unsearched(state: ScanState) -> list[str]:
    """Each search that needs a key, and each one with no full answer."""
    need_key = r"SKIPPED\. (\S+) is not set\. (.*)"
    rows = [
        f"{source}: "
        + re.sub(need_key, r"\2 (key name: \1)", how).replace("SKIPPED. ", "")
        for source, how in state.locked_sources()
    ]
    return rows + _unanswered(state)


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


def receivers(state: ScanState) -> list[str]:
    """The hosts that got data of the person. A timeout is no proof of the opposite."""
    hosts: dict[str, set[str]] = {}
    for name, r in state.results.items():
        # the browser of the user opened the pages
        if r.sent and name != SOURCE:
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
            more = [f"and {len(known) - 10} more"] * (len(known) > 11)
            shown = ", ".join([*known[: 10 if more else None], *more])
            items.append(f"{LABELS.get(name, name)}: {shown or 'hosts not recorded'}")
    if items:
        items.append(
            "Each one got only the identifier that it searched for. The hosts of the "
            "profile pictures, and the sites that Maigret checks, are not in this "
            "list."
        )
    return items
