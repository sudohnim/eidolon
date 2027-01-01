"""Run-to-run monitoring: what changed since the last scan of this target.

OSINT value compounds over time - "you are in 14 breaches" is a snapshot, "2 of
those are new since March" is intelligence. ``dedup_key`` was designed as the
stable identity of a fact across scans, and this module is what finally uses it:
match the current findings against the previous scan's by key, carry ``first_seen``
forward, and report what appeared and what disappeared.

The last scan is the last one of the same person (``core/repository.py``).
"""

from __future__ import annotations

from datetime import datetime, timezone

from eidolon.core.findings import Finding, FindingAdapter
from eidolon.core.state import ScanDiff, ScanState


def previous_findings(old: dict) -> list[Finding]:
    """The findings of the last scan, and those that it could not check."""
    unchecked = (old.get("diff") or {}).get("unchecked_findings") or []
    out: list[Finding] = []
    for item in (*(old.get("findings") or []), *unchecked):
        try:
            out += FindingAdapter.validate_python([item])
        except ValueError:  # a finding of an old version must not stop the rest
            continue
    return out


def not_searched(old: dict, state: ScanState) -> set[str]:
    """The identifiers of an ``old`` scan that this scan does not search."""
    place = ("location_city", "location_state", "location_zip")
    moved = any((old.get(k) or "") != (getattr(state, k) or "") for k in place)
    now = {s.value.lower() for s in state.selectors if not (moved and s.kind == "name")}
    return {s["value"].lower() for s in old.get("selectors") or []} - now


def apply_temporal(
    previous: list[Finding],
    current: list[Finding],
    now: datetime | None = None,
    finished: set[str] | None = None,
    not_searched: set[str] | None = None,
) -> ScanDiff:
    """Stamp ``first_seen``/``last_seen`` on ``current`` (in place) and diff.

    A fact seen before keeps its original ``first_seen`` - that is the age of
    the exposure, the number an analyst actually wants. A fact present last time
    and absent now is resolved only if every source that found it is in
    ``finished`` (None = all finished), and its identifier is not in
    ``not_searched``. Otherwise its state is unknown.
    """
    ts = now or datetime.now(timezone.utc)
    if not previous:
        # First scan of this target: stamp the baseline, but report no changes -
        # "everything is new" is noise, and compared=False already says why.
        for f in current:
            f.first_seen = f.first_seen or ts
            f.last_seen = ts
        return ScanDiff(compared=False, unchanged_count=len(current))
    prev_by_key = {f.dedup_key: f for f in previous if f.dedup_key}

    new_keys: list[str] = []
    for f in current:
        prior = prev_by_key.get(f.dedup_key)
        f.first_seen = (prior.first_seen if prior and prior.first_seen else None) or ts
        f.last_seen = ts
        if prior is None:
            new_keys.append(f.dedup_key)

    current_keys = {f.dedup_key for f in current}
    absent = [f for f in prev_by_key.values() if f.dedup_key not in current_keys]
    unchecked = [
        f
        for f in absent
        if (finished is not None and not finished.issuperset(f.sources))
        or f.selector.lower() in (not_searched or ())
    ]

    def titles(findings: list[Finding]) -> list[str]:
        # an unverified profile is probably a stranger's, so it is no news
        return [
            f.title or f.dedup_key for f in findings if f.confidence != "unverified"
        ]

    new = [f for f in current if f.dedup_key in set(new_keys)]
    return ScanDiff(
        compared=bool(previous),
        new_findings=titles(new),
        resolved_findings=titles([f for f in absent if f not in unchecked]),
        unchecked_findings=unchecked,
        unchanged_count=len(current) - len(new),
    )
