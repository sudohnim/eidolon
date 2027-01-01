"""One list of leaks: what the results show, and the paths to the private facts.

Each scan makes the list again, so the next scan is the proof of a change.
"""

from __future__ import annotations

import logging
from collections.abc import Collection
from datetime import date
from typing import cast
from urllib.parse import urlsplit

from eidolon.analysis.sites import deletion_url
from eidolon.core import people, repository
from eidolon.core.findings import Account, BrokerExposure, Severity
from eidolon.core.leaks import (
    AGENT,
    Leak,
    LeakFix,
    Proof,
    Seen,
    Status,
    in_order,
    next_status,
)
from eidolon.core.monitoring import not_searched
from eidolon.core.pages import SOURCE
from eidolon.core.request import decision_key
from eidolon.core.state import (
    InputClassification,
    LeakPath,
    PathStatus,
    PathStep,
    ScanState,
)
from eidolon.pipeline import paths as search
from eidolon.pipeline.decisions import decision_node, decision_value
from eidolon.pipeline.groups import of_account
from eidolon.pipeline.leaks import leaks_of
from eidolon.pipeline.leaks.brokers import broker_fix
from eidolon.pipeline.leaks.common import leak_id, listed, make, page_id
from eidolon.pipeline.leaks.profiles import FACETS, GITHUB, shown_facts
from eidolon.pipeline.paths import Fix, Page, Tie
from eidolon.sources.registry import resolve_name

logger = logging.getLogger(__name__)

#: a private fact of the same type is no path
_SAME = {"email": "email", "phone": "phone", "name": "name"}
_PRIVATE = {
    "address": "home address",
    "phone": "phone number",
    "name": "real name",
    "relatives": "relatives",
}


def starts(state: ScanState) -> list[InputClassification]:
    known = [c for c in state.classifications if c.type in (*_SAME, "username")]
    wanted = {x.lower() for x in state.start_from}
    return [c for c in known if c.value.lower() in wanted] or known


def _why(tie: Tie) -> str:
    where = tie.source.person.label
    if tie.hidden:
        return f"a search for {where}"
    if tie.source.key == "start":
        return where if tie.kind != "username" else "your username"
    kind = tie.kind.removeprefix("large ")
    return f"a link with {where}" if kind == "link" else f"same {kind} as {where}"


def _steps(key: str, reached: dict[str, list[Tie]], pages: dict[str, Page]) -> list:
    return [
        PathStep(
            page=step,
            label=pages[step].person.label,
            url=getattr(pages[step].finding, "url", ""),
            why=list(dict.fromkeys(_why(t) for t in reached[step])),
            sources=pages[step].finding.sources
            or [pages[step].finding.provenance.source],
            searched=pages[step].finding.selector.lower(),
        )
        for step in search.route(key, reached)
    ]


def _find(state: ScanState, pages: list[Page]) -> list[LeakPath]:
    by_key = {p.key: p for p in pages}
    out = []
    for given in starts(state):
        start = search.start_page(state, given)
        reached = search.reach(start, pages)
        hide = [h for h in state.hide if h != _SAME.get(given.type)]
        for kind, key in search.ends(hide, reached, by_key):
            out.append(
                LeakPath(
                    id=leak_id(start.person.label, kind, key),
                    start=start.person.label,
                    hide=kind,
                    shown=by_key[key].shows[kind],
                    steps=_steps(key, reached, by_key),
                )
            )
    return out


def _opens(state: ScanState, known: set[str]) -> dict[str, int]:
    """For each page that is not sure: the new paths, if it is the user's."""
    out = {}
    for f in state.findings_of(Account):
        if f.confidence == "unverified" and shown_facts(of_account(f)):
            mine = [*state.mine, decision_value(f)]
            then = decision_node(state.model_copy(update={"mine": mine}))
            pages = search.pages(then, resolve_name(then) or "")
            out[f.dedup_key] = len({p.id for p in _find(then, pages)} - known)
    return out


def _change(fix: Fix, page: Page, pages: list[Page]) -> LeakFix:
    f, label = page.finding, page.person.label
    if isinstance(f, BrokerExposure):
        # one request can cover several sites
        same = [p.finding for p in pages if search._whole(p) == fix]
        found = {x.dedup_key: x for x in same}
        return broker_fix(cast(list[BrokerExposure], [*found.values()]))
    site = getattr(f, "platform", "") or label
    url = getattr(f, "url", "")
    if fix.method == "delete":
        return LeakFix(
            skill="account-delete",
            title=f"Delete your {site} account",
            how="Save what you want to keep first",
            inputs={"site": site, "page": url, "form": deletion_url(site)},
            done_by=AGENT,
            effort=5,
            days=30,
        )
    inputs: dict[str, str | list[str]] = {"site": site, "page": url}
    how, effort = "", 2
    if fix.method == "google":
        title = "Change the name on your Google account"
        inputs["form"] = "https://myaccount.google.com/profile/name"
    elif fix.facet == "username":
        title = f"Change your username on {site}"
        how, effort = "Do not use a name that you use on another site", 4
    else:
        title = f"Remove {FACETS[fix.facet]} from {site}"
    if site == "GitHub" and fix.facet == "contact":
        inputs["form"] = "https://github.com/settings/emails"
        how = "Turn on 'Keep my email addresses private'. Old commits keep the address"
    elif site == "GitHub" and fix.facet in GITHUB:
        inputs["github"] = GITHUB[fix.facet]
    return LeakFix(
        skill="profile-cleanup",
        title=title,
        how=how,
        inputs=inputs | {"facts": [fix.facet]},
        done_by=AGENT,
        effort=effort,
        days=1,
    )


def _finds(paths: list[LeakPath]) -> str:
    starts = listed(dict.fromkeys(p.start for p in paths))
    facts = listed(dict.fromkeys(_PRIVATE.get(p.hide, p.hide) for p in paths))
    return f"stranger who knows {starts} can find your {facts}"


def _proof(path: LeakPath) -> list[Proof]:
    steps = [
        Proof(text=f"{s.label} ({', '.join(s.why)})", url=s.url) for s in path.steps
    ]
    steps[-1].text += f" shows your {_PRIVATE.get(path.hide, path.hide)}: {path.shown}"
    return steps


def _broken_page(fix: Fix, pages: list[Page]) -> Page:
    return next(p for p in pages if p.key == fix.target or search._whole(p) == fix)


def _plan(
    state: ScanState, pages: list[Page], paths: list[LeakPath], before: list[Leak]
) -> tuple[list[LeakPath], dict[Fix, set[str]]]:
    """The easiest changes, each with the paths that it breaks."""
    said = {x.id: x.status for x in before}
    every = _every_fix(pages)
    done = {f for f in every if said.get(leak_id(*f)) == "done"}
    refused = {f for f in every if said.get(leak_id(*f)) == "accepted"}
    begin = [
        (
            search.start_page(state, given),
            [h for h in state.hide if h != _SAME.get(given.type)],
        )
        for given in starts(state)
    ]
    result = search.plan(begin, pages, done, refused)
    stuck = {leak_id(*goal) for goal in result.stuck}
    paths = [p.model_copy(update={"fixable": p.id not in stuck}) for p in paths]
    known = {p.id for p in paths}
    breaks = {f: {leak_id(*g) for g in result.breaks[f]} & known for f in result.fixes}
    return paths, {f: broken for f, broken in breaks.items() if broken}


def _every_fix(pages: list[Page]) -> set[Fix]:
    return {
        fix
        for page in pages
        for fix in (search._whole(page), *(search._edit(page, f) for f in FACETS))
        if fix
    }


def _on_paths(
    leaks: list[Leak],
    pages: list[Page],
    paths: list[LeakPath],
    changes: dict[Fix, set[str]],
) -> list[Leak]:
    """Put the changes of the plan, and what a stranger finds, into the list."""
    out = {x.id: x for x in leaks}
    for fix, broken in changes.items():
        page = _broken_page(fix, pages)
        ways = sorted((p for p in paths if p.id in broken), key=lambda p: len(p.steps))
        whole = search._whole(page)
        out.pop(page_id(page.finding.dedup_key), None)
        group = out.pop(leak_id(*whole) if whole else "", None)
        # the results have a leak for each full page, except for an account
        leak = group if group and fix == whole else None
        leak = leak or make(
            leak_id(*fix), "", _change(fix, page, pages), [page.finding]
        )
        out[leak.id] = leak.model_copy(
            update={
                "leak": f"A {_finds(ways)} through {page.person.label}",
                "harm": "",
                "is_it_you": page.finding.confidence,
                "severity": Severity.HIGH,
                "proof": _proof(ways[0]),
                "paths": [p.id for p in ways],
            }
        )
    by_key = {p.key: p.finding for p in pages}
    for path in paths:
        if path.status == "open" and not path.fixable:
            last = path.steps[-1]
            key = last.page.partition("#")[0]
            leak = out.get(page_id(key)) or make(
                page_id(key),
                "",
                LeakFix(
                    skill="public-record",
                    title=f"No change removes your data from {last.label}",
                    effort=6,
                ),
                [by_key[last.page]],
            )
            out[leak.id] = leak.model_copy(
                update={
                    "leak": f"A {_finds([path])}, and no change closes this path",
                    "harm": "",
                    "proof": _proof(path),
                    "severity": Severity.HIGH,
                    "paths": [*leak.paths, path.id],
                }
            )
    for path in paths:
        if path.status != "undecided":
            continue
        keys = {s.page.partition("#")[0] for s in path.steps}
        for leak in list(out.values()):
            if leak.status == "undecided" and keys & set(leak.pages):
                more = "" if leak.paths else f". If yes, a {_finds([path])}"
                out[leak.id] = leak.model_copy(
                    update={
                        "leak": leak.leak + more,
                        "severity": Severity.HIGH,
                        "paths": [*leak.paths, path.id],
                    }
                )
    return list(out.values())


def _compare(
    state: ScanState,
    now: list[LeakPath],
    old: list[LeakPath],
    scanned: bool,
    skipped: Collection[str],
) -> list[LeakPath]:
    """The state of each path, against the last scan."""
    before = {p.id: p for p in old}
    ran = {r.name for r in state.results.values()} - state.unfinished()
    failed = bool(state.failed_sources())
    begin = {search.start_page(state, c).person.label for c in starts(state)}
    others = {decision_key(x) for x in state.not_mine}
    level = {f.dedup_key: f.confidence for f in cast(list, state.findings)}

    def look(path: LeakPath) -> Seen:
        """What the results say about a path that they do not show."""
        shown = {decision_key(x) for x in (path.shown, *(s.url for s in path.steps))}
        if shown - {""} & others or path.hide not in state.hide:
            return "a stranger"
        if not scanned:
            return "not scanned"
        keys = {s.page.split("#")[0]: s for s in path.steps}
        gone = [s for key, s in keys.items() if key not in level]
        # without the proof of a failed source, a page can look like a stranger's
        doubt = failed and any(level.get(k) == "unverified" for k in keys)
        checked = path.start in begin and not doubt
        checked = checked and all(ran >= set(s.sources) for s in gone)
        checked = checked and not any(s.searched in skipped for s in gone)
        return "gone" if checked else "unknown"

    out = []
    for path in now:
        was = before.pop(path.id, None)
        copied = any(_copied(state, s.sources) for s in path.steps)
        unsure = path.status == "undecided"
        seen: Seen = "unsure" if unsure else "copied" if copied else "shown"
        path.status = cast(PathStatus, next_status(was.status if was else "open", seen))
        path.back = bool(was and (was.back or was.status == "closed"))
        out.append(path)
    for path in before.values():
        if status := next_status(path.status, look(path)):
            if status == "closed" != path.status:
                path.closed_on = f"{date.today()}"
            path.status = cast(PathStatus, status)
            out.append(path)
    return out


def _copied(state: ScanState, sources: list[str]) -> bool:
    """The result is a copy from an earlier scan."""
    return bool(sources) and set(sources) <= state.carried.keys()


def _merge(
    state: ScanState,
    now: list[Leak],
    before: list[Leak],
    scanned: bool,
    skipped: Collection[str],
    looked: Collection[str],
) -> list[Leak]:
    """The state of each leak, against the list ``before``."""
    old = {x.id: x for x in before}
    out = []
    for leak in now:
        was = old.pop(leak.id, None)
        seen: Seen = "shown"
        if leak.status == "undecided":
            seen = "unsure"
        elif _copied(state, leak.sources):
            seen = "copied"
        elif was and was.status == "done":
            # a new breach needs a new answer; a page must be gone at the check date
            looks = scanned or bool(set(leak.pages) & set(looked))
            late = looks and "" < was.check_on <= _last_seen(state, leak)
            grown = leak.fix.days is None and not set(leak.pages) <= set(was.pages)
            seen, leak.back = "again" if late or grown else "shown", late
        leak.status = cast(Status, next_status(was.status if was else "open", seen))
        if was and seen != "unsure":
            leak.back = leak.back or was.back or was.status == "closed"
        if was and leak.status == "done":
            leak.done_on, leak.check_on = was.done_on, was.check_on
        out.append(leak)
    for leak in old.values():
        gone = bool(leak.pages) and set(leak.pages) <= set(looked)
        seen = "gone" if gone else _missing(state, leak, now, scanned, skipped)
        if status := next_status(leak.status, seen):
            day = leak.closed_on if leak.status == "closed" else f"{date.today()}"
            update = {"status": status, "closed_on": day if status == "closed" else ""}
            out.append(leak.model_copy(update=update))
    return out


def _last_seen(state: ScanState, leak: Leak) -> str:
    """The day on which a source or the user saw the pages of the leak."""
    found = [f for f in cast(list, state.findings) if f.dedup_key in leak.pages]
    days = [f.provenance.retrieved_at for f in found if f.sources == [SOURCE]]
    if not days or len(days) < len(found):
        return date.today().isoformat()
    return max(f"{day.date()}" for day in days if day)


def _missing(
    state: ScanState,
    leak: Leak,
    now: list[Leak],
    scanned: bool,
    skipped: Collection[str],
) -> Seen:
    """Why the results do not show a leak now."""
    others = {f.dedup_key for f in cast(list, state.rejected)}
    if leak.pages and set(leak.pages) <= others:
        return "a stranger"
    if not scanned:
        return "not scanned"
    if leak.paths:
        ways = {p.status for p in state.paths if p.id in leak.paths}
        if "unchecked" in ways:
            return "unknown"
        if "closed" in ways:
            return "gone"
        late = leak.status == "done" and leak.check_on <= f"{date.today()}"
        return "elsewhere" if ways and not late else "covered"
    level = {f.dedup_key: f.confidence for f in cast(list, state.findings)}
    # without the proof of a failed source, a page can look like a stranger's
    doubt = any(level.get(p) == "unverified" for p in leak.pages)
    here = [
        x
        for x in now
        if x.paths
        or x.fix.skill == leak.fix.skill
        or (x.status == "undecided" and not doubt)
    ]
    if any(set(leak.pages) <= set(x.pages) for x in here):
        return "covered"
    ran = {r.name for r in state.results.values()} - state.unfinished()
    unknown = (
        not set(leak.sources) <= ran
        or bool(set(leak.searched) & set(skipped))
        or (doubt and bool(state.failed_sources()))
    )
    return "unknown" if unknown else "gone"


def close(
    state: ScanState,
    paths: list[LeakPath],
    leaks: list[Leak],
    scanned: bool = True,
    skipped: Collection[str] = (),
    looked: Collection[str] = (),
) -> ScanState:
    """Make the list again, and compare it with the ``paths`` and ``leaks`` of the
    last one. ``skipped`` has the identifiers that this scan did not search, and
    ``looked`` the results that the user looked at now."""
    now: list[Leak] = []
    every: list[LeakPath] = []
    # an older list has the pages that are now only in the list of the requests
    leaks = [x for x in leaks if x.paths or x.fix.skill != "broker-optout"]
    if state.hide:
        pages = search.pages(state, resolve_name(state) or "")
        sure = [p for p in pages if p.finding.confidence in ("probable", "confirmed")]
        every, changes = _plan(state, sure, _find(state, sure), leaks)
        known = {p.id for p in every}
        every += [
            p.model_copy(update={"status": "undecided"})
            for p in _find(state, pages)
            if p.id not in known
        ]
        now = leaks_of(state, _opens(state, {p.id for p in every}))
        now = _on_paths(now, pages, every, changes)
        # the user has given an answer about this page
        said = [x for x in leaks if x.status in ("done", "accepted") and x.paths]
        kept = {p for x in said for p in x.pages}
        now = [x for x in now if x.paths or not set(x.pages) <= kept]
        every = _compare(state, every, paths, scanned, skipped)
    else:
        now = leaks_of(state)
    state = state.model_copy(update={"paths": every})
    leaks = in_order(_merge(state, now, leaks, scanned, skipped, looked))
    logger.info("closing: %d paths, %d leaks", len(every), len(leaks))
    return state.model_copy(update={"leaks": leaks})


def closing_node(state: ScanState) -> ScanState:
    try:
        last = repository.last_scan(state)
        before = people.load(state.person).leaks
        paths = [LeakPath.model_validate(p) for p in last.get("paths") or []]
        return close(state, paths, before, skipped=not_searched(last, state))
    except Exception as exc:
        # the report must still come out
        logger.error("closing: no plan - %s", type(exc).__name__)
        return state


def no_way(state: ScanState) -> str:
    """The answer about the private facts that no page leads to."""
    known = starts(state)
    asked = [h for h in state.hide if any(h != _SAME.get(c.type) for c in known)]
    found = {p.hide for p in state.paths if p.status != "closed"}
    if not (facts := [f"your {h}" for h in asked if h not in found]):
        return ""
    return f"We found no way from {listed(c.value for c in known)} to {listed(facts)}"


def due(state: ScanState) -> bool:
    """A change is old enough for a scan to prove it."""
    today = date.today().isoformat()
    return any("" < x.check_on <= today for x in state.leaks if x.status == "done")


def safe_link(url: str) -> bool:
    return urlsplit(url).scheme in ("http", "https")
