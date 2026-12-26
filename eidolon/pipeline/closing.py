"""The plan that closes the paths to the private facts, and the proof that it did.

Each scan searches the paths again, so the next scan is the proof.
"""

from __future__ import annotations

import hashlib
import logging
from collections.abc import Iterable
from datetime import date, timedelta
from typing import cast
from urllib.parse import urlsplit

from eidolon.core.findings import Account, BrokerExposure
from eidolon.core.registry import resolve_name
from eidolon.core.state import (
    Action,
    InputClassification,
    LeakPath,
    PathStep,
    ScanState,
)
from eidolon.pipeline import paths as search
from eidolon.pipeline.decisions import _key
from eidolon.pipeline.earlier import earlier_scan
from eidolon.pipeline.paths import Fix, Page, Tie
from eidolon.sources.privacy_url_lookup import deletion_url

logger = logging.getLogger(__name__)

#: a private fact of the same type is no path
_SAME = {"email": "email", "phone": "phone", "name": "name"}
_FACET_WORDS = {
    "contact": "your email and phone number",
    "address": "your address",
    "place": "your place",
    "relatives": "your relatives",
    "age": "your birth date",
    "picture": "your picture",
    "link": "the links to your other pages",
    "name": "your real name",
}
#: page part -> the fields of a GitHub profile
_GITHUB = {
    "name": ["name"],
    "place": ["location"],
    "employer": ["company", "bio"],
    "link": ["blog", "twitter_username"],
}


def _id(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:6]


def _fix_id(fix: Fix) -> str:
    return _id(*fix)


def starts(state: ScanState) -> list[InputClassification]:
    known = [c for c in state.classifications if c.type in (*_SAME, "username")]
    wanted = {x.lower() for x in state.start_from}
    return [c for c in known if c.value.lower() in wanted] if wanted else known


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
                    id=_id(start.person.label, kind, key),
                    start=start.person.label,
                    hide=kind,
                    shown=by_key[key].shows[kind],
                    steps=_steps(key, reached, by_key),
                )
            )
    return out


def _action(fix: Fix, page: Page, broken: Iterable[str]) -> Action:
    f, label = page.finding, page.person.label
    action = Action(id=_fix_id(fix), title="", paths=sorted(broken))
    site = getattr(f, "platform", "") or label
    action.url = getattr(f, "url", "")
    if fix.method == "optout":
        assert isinstance(f, BrokerExposure)
        action.title = f"Ask {f.broker or f.domain} to remove your page"
        action.how = (
            "Give only the data that the page already shows. Use a separate email "
            "address. The site can keep your data for other buyers, such as the police"
        )
        action.url = f.opt_out_url
        action.days = search.optout_days(f.domain)
    elif fix.method == "delete":
        action.title = f"Delete your {site} account"
        action.how = "Save what you want to keep first"
        action.url = deletion_url(site) or action.url
        action.days = 30
    elif fix.method == "ask":
        action.title = f"Remove yourself from the website {site}"
        action.how = "If it is not your website, write to the owner"
        action.days = 14
    elif fix.method == "whois":
        action.title = f"Turn on WHOIS privacy for {f.title}"
        action.how = "Do it at your registrar. Old copies of the entry stay for sale"
    elif fix.method == "google":
        action.title = "Change the name on your Google account"
        action.url = "https://myaccount.google.com/profile/name"
    elif fix.facet == "username":
        action.title = f"Change your username on {site}"
        action.how = "Do not use a name that you use on another site"
    else:
        what = _FACET_WORDS.get(fix.facet, f"your {fix.facet}")
        action.title = f"Remove {what} from {site}"
        if site == "GitHub":
            action.github = _GITHUB.get(fix.facet, [])
            if fix.facet == "contact":
                action.url = "https://github.com/settings/emails"
                action.how = (
                    "Turn on 'Keep my email addresses private'. Old commits keep the "
                    "address"
                )
    return action


def _broken_page(fix: Fix, pages: list[Page]) -> Page:
    return next(p for p in pages if p.key == fix.target or search._whole(p) == fix)


def _plan(
    state: ScanState, pages: list[Page], paths: list[LeakPath], old: list[Action]
) -> tuple[list[LeakPath], list[Action]]:
    kept = {a.id: a for a in old}
    every = _every_fix(pages)
    done = {
        f
        for f in every
        if kept.get(_fix_id(f), Action(id="", title="")).status == "done"
    }
    refused = {
        f for f in every if _fix_id(f) in kept and kept[_fix_id(f)].status == "skipped"
    }
    begin = [
        (
            search.start_page(state, given),
            [h for h in state.hide if h != _SAME.get(given.type)],
        )
        for given in starts(state)
    ]
    result = search.plan(begin, pages, done, refused)
    stuck = {_id(*goal) for goal in result.stuck}
    paths = [p.model_copy(update={"fixable": p.id not in stuck}) for p in paths]
    known = {p.id for p in paths}
    actions = []
    for fix in result.fixes:
        broken = {_id(*goal) for goal in result.breaks[fix]} & known
        if not broken:
            continue
        action = _action(fix, _broken_page(fix, pages), broken)
        before = kept.get(action.id)
        if before and before.status == "done":
            action = action.model_copy(
                update=before.model_dump(include={"status", "done_on", "check_on"})
            )
        actions.append(action)
    actions.sort(key=lambda a: (-len(a.paths), a.title))
    return paths, actions


def _every_fix(pages: list[Page]) -> set[Fix]:
    facets = (*_FACET_WORDS, "employer", "school", "username")
    return {
        fix
        for page in pages
        for fix in (search._whole(page), *(search._edit(page, f) for f in facets))
        if fix
    }


def _compare(
    state: ScanState, now: list[LeakPath], old: list[LeakPath], scanned: bool
) -> list[LeakPath]:
    """The state of each path, against the last scan."""
    today = date.today().isoformat()
    before = {p.id: p for p in old}
    ran = {r.name for r in state.results.values()}
    unknown = {r.name for r in state.results.values() if r.status != "ok" or r.detail}
    failed = any(r.status == "error" for r in state.results.values())
    begin = {search.start_page(state, c).person.label for c in starts(state)}
    out = []
    for path in now:
        was = before.pop(path.id, None)
        # the page can be a copy from an earlier scan
        stale = any(
            s.sources and set(s.sources) <= state.carried.keys() for s in path.steps
        )
        if stale and path.status == "open":
            path.status = "unchecked"
        path.back = bool(was and (was.back or was.status == "closed"))
        out.append(path)
    others = {_key(x) for x in state.not_mine}
    level = {f.dedup_key: f.confidence for f in cast(list, state.findings)}
    for path in before.values():
        said = {_key(x) for x in (path.shown, *(s.url for s in path.steps)) if x}
        if said & others or path.hide not in state.hide or path.status == "undecided":
            continue
        if scanned and path.status != "closed":
            keys = {s.page.split("#")[0]: s for s in path.steps}
            gone = [s for key, s in keys.items() if key not in level]
            # without the proof of a failed source, a page can look like a stranger's
            doubt = failed and any(level.get(k) == "unverified" for k in keys)
            checked = path.start in begin and not doubt
            checked = checked and all(ran - unknown >= set(s.sources) for s in gone)
            path.status = "closed" if checked else "unchecked"
            path.closed_on = today if checked else ""
        elif not scanned and path.status == "open":
            continue
        out.append(path)
    return out


def close(state: ScanState, old: dict, scanned: bool = True) -> ScanState:
    """Find the paths, compare them with the last scan, and plan the changes."""
    pages = search.pages(state, resolve_name(state) or "")
    sure = [p for p in pages if p.finding.confidence in ("probable", "confirmed")]
    old_actions = [Action.model_validate(a) for a in old.get("actions") or []]
    found, actions = _plan(state, sure, _find(state, sure), old_actions)
    known = {p.id for p in found}
    maybe = [
        p.model_copy(update={"status": "undecided"})
        for p in _find(state, pages)
        if p.id not in known
    ]
    before = [LeakPath.model_validate(p) for p in old.get("paths") or []]
    paths = _compare(state, found + maybe, before, scanned)
    status = {p.id: p.status for p in paths}
    planned = {a.id for a in actions}
    for action in old_actions:
        if action.id in planned or action.status == "open":
            continue
        left = {status.get(p, "closed") for p in action.paths}
        if action.status == "done" and left == {"closed"}:
            action.status = "proven"
        actions.append(action)
    logger.info("closing: %d paths, %d changes", len(paths), len(actions))
    return state.model_copy(update={"paths": paths, "actions": actions})


def closing_node(state: ScanState) -> ScanState:
    try:
        old = earlier_scan(state)
        state = state.model_copy(
            update={
                "hide": state.hide or old.get("hide") or [],
                "start_from": state.start_from or old.get("start_from") or [],
            }
        )
        return close(state, old) if state.hide else state
    except Exception as exc:
        # the report must still come out
        logger.error("closing: no plan - %s", type(exc).__name__)
        return state


def mark(action: Action, status: str) -> Action:
    """Set what the user did about a change, and when to look again."""
    today = date.today()
    done = status == "done"
    return action.model_copy(
        update={
            "status": status,
            "done_on": today.isoformat() if done else "",
            "check_on": (
                (today + timedelta(days=action.days)).isoformat() if done else ""
            ),
        }
    )


def undecided(state: ScanState) -> list[tuple[PathStep, str]]:
    """The pages that the user must decide on, with the --mine value of each."""
    findings = {f.dedup_key: f for f in cast(list, state.findings)}
    out: dict[str, tuple[PathStep, str]] = {}
    for path in state.paths:
        if path.status != "undecided":
            continue
        for step in path.steps:
            f = findings.get(step.page.split("#")[0])
            if f is None or f.confidence in ("probable", "confirmed"):
                continue
            value = f.url if isinstance(f, Account) else getattr(f, "address", "")
            if isinstance(f, BrokerExposure):
                value = path.shown.split("; ")[0] if path.hide == "address" else ""
                value = value or next(
                    (x for r in f.records for x in (r.url, *r.addresses) if x), ""
                )
            if value:
                out.setdefault(_key(value), (step, value))
    return list(out.values())


def path_line(path: LeakPath) -> str:
    """your username > GitHub (same username) > Spokeo (same name) > the fact"""
    steps = [f"{s.label} ({', '.join(s.why)})" for s in path.steps]
    return " > ".join([path.start, *steps, f"your {path.hide}: {path.shown}"])


def due(state: ScanState) -> bool:
    """A change is old enough for a scan to prove it."""
    today = date.today().isoformat()
    return any(a.status == "done" and a.check_on <= today for a in state.actions)


def safe_link(url: str) -> bool:
    return urlsplit(url).scheme in ("http", "https")
