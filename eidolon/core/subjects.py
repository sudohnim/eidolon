"""One file for each person, over all their scans.

A scan is one moment. This file keeps the rest: who it is, what the user said,
and the list of the scans.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
import uuid
from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path

from pydantic import BaseModel, Field

from eidolon.config import is_test_mode
from eidolon.core import repository
from eidolon.core.leaks import Leak
from eidolon.core.names import given_names, name_words
from eidolon.core.optout import OptOut
from eidolon.core.pages import SeenPage
from eidolon.core.places import WHOLE_CITY, state_code
from eidolon.core.request import decision_key
from eidolon.core.state import HideKind, KnownFacts, ScanState

logger = logging.getLogger(__name__)

#: the fields that an old scan and this version have in common
_KEPT = {
    *("scanned_at", "classifications", "leaks", "known", "hide"),
    *("mine", "not_mine", "start_from"),
    *("location_city", "location_state", "location_zip"),
}
_THREADS = threading.RLock()
_held = False


@contextmanager
def alone() -> Iterator[None]:
    """One at a time, also between programs: each chat has its own server."""
    global _held
    with _THREADS:
        if _held:
            yield
            return
        folder = repository.output_dir()
        folder.mkdir(parents=True, exist_ok=True)
        # a lock of SQLite works on each system, and ends with its program
        with closing(sqlite3.connect(folder / "lock.db", timeout=60)) as lock:
            lock.execute("BEGIN EXCLUSIVE")
            _held = True
            try:
                yield
            finally:
                _held = False


class Subject(BaseModel):
    id: str = Field(default_factory=lambda: uuid.uuid4().hex[:8])
    changed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    #: "email:jane@b.com": a scan with the same sign is about the same subject
    signs: list[str] = []
    mine: list[str] = []
    not_mine: list[str] = []
    #: the companies and websites that the user confirmed
    orgs: list[str] = []
    known: KnownFacts = KnownFacts()
    hide: list[HideKind] = []
    start_from: list[str] = []
    #: the list of the newest scan, with the answers of the user
    leaks: list[Leak] = []
    #: what the user saw in a browser, one entry for each link
    pages: list[SeenPage] = []
    #: one entry for each page on a people-search site, and one for each search
    optouts: list[OptOut] = []
    #: the id and the time of each scan
    scans: dict[str, datetime] = {}

    @classmethod
    def of(cls, state: ScanState) -> Subject:
        """What one scan says."""
        return cls(
            changed_at=state.scanned_at,
            signs=sorted(signs(state)),
            mine=state.mine,
            not_mine=state.not_mine,
            orgs=[c.value for c in state.classifications if c.type == "org"],
            known=state.known,
            hide=state.hide,
            start_from=state.start_from,
            leaks=state.leaks,
        )

    def add(self, newer: Subject) -> None:
        """Take over what is newer. The last answer about a page counts."""
        no = {decision_key(x) for x in newer.not_mine}
        said = no | {decision_key(x) for x in newer.mine}

        def keep(old: list[str], against: set[str], new: list[str]) -> list[str]:
            left = [x for x in old if decision_key(x) not in against]
            return list(dict.fromkeys([*left, *new]))

        self.signs = keep(self.signs, set(), newer.signs)
        self.mine = keep(self.mine, said, newer.mine)
        self.not_mine = keep(self.not_mine, said, newer.not_mine)
        self.orgs = keep(self.orgs, no, newer.orgs)
        facts = {k: v for k, v in newer.known.model_dump().items() if v}
        self.known = self.known.model_copy(update=facts)
        self.hide = newer.hide or self.hide
        self.start_from = newer.start_from or self.start_from
        self.leaks = list({x.id: x for x in (*self.leaks, *newer.leaks)}.values())
        self.pages = list({p.key: p for p in (*self.pages, *newer.pages)}.values())
        self.optouts = list(
            {x.key: x for x in (*self.optouts, *newer.optouts)}.values()
        )
        self.scans |= newer.scans


def signs(state: ScanState) -> set[str]:
    """What tells this person from another one."""
    city = (state.location_city or "").strip().lower()
    city = "new york" if city in WHOLE_CITY else city
    region = (state.location_state or "").strip().lower()
    region = state_code(region) or region
    places = [state.location_zip, f"{city}, {region}" if city else ""]
    places = [p for p in places if p] or [region] * bool(region)
    out = set()
    for given in state.classifications:
        if given.type in ("email", "phone", "username"):
            out.add(f"{given.type}:{given.value.lower()}")
        elif given.type == "name":
            name = " ".join(name_words(given.value))
            out |= {f"home:{name}, {place}" for place in places}
    return out


def _apart(a: KnownFacts, b: KnownFacts) -> bool:
    """Whether two people with one name and one place are not the same."""
    years = {x.birth_year for x in (a, b)} - {None}
    short, long = sorted((x.middle_name.lower() for x in (a, b)), key=len)
    return len(years) > 1 or not long.startswith(short)


def _first_names(subject: Subject) -> set[str]:
    signs = (s.removeprefix("home:") for s in subject.signs if s.startswith("home:"))
    return {sign.split(",")[0].split(" ")[0] for sign in signs}


def _two_people(a: Subject, b: Subject) -> bool:
    """Whether the first names differ. A family can share a phone or an email."""
    ours, theirs = _first_names(a), _first_names(b)
    return bool(ours and theirs) and not any(
        y in given_names(x) or x[:1] == y[:1] and 1 in (len(x), len(y))
        for x in ours
        for y in theirs
    )


def _same(one: Subject, every: list[Subject]) -> list[Subject]:
    """The files about the same person, the oldest first."""
    exact: list[Subject] = []
    near: list[Subject] = []
    for subject in sorted(every, key=lambda s: s.changed_at, reverse=True):
        shared = set(one.signs) & set(subject.signs)
        if any(not s.startswith("home:") for s in shared):
            # a scan of only the shared phone belongs to the newest of them
            if not any(_two_people(subject, s) for s in (one, *exact)):
                exact.append(subject)
        elif shared:
            near.append(subject)
    for subject in near:
        if not any(_apart(subject.known, s.known) for s in (one, *exact)):
            exact.append(subject)
    return sorted(exact, key=lambda s: s.changed_at)


def _join(same: list[Subject]) -> Subject:
    first, *newer = same or [Subject()]
    for subject in newer:
        first.add(subject)
    return first


def _folder() -> Path:
    # invented data must not get into the file of a real person
    name = "test-subjects" if is_test_mode() else "subjects"
    return repository.output_dir() / name


def _write(subject: Subject) -> None:
    text = subject.model_dump_json(indent=2)
    repository.write(_folder() / f"{subject.id}.json", text)


def _every() -> list[Subject]:
    """All files. The first time, the scans on the disk make them."""
    if _folder().exists():
        paths = sorted(_folder().glob("*.json"))
        return [Subject.model_validate_json(p.read_text()) for p in paths]
    every: list[Subject] = []
    for ref in reversed(repository.list_scans()):
        data = repository.load_scan_state(ref.scan_id)
        if data.get("test_data") and not is_test_mode():
            continue
        kept = {k: data[k] for k in _KEPT & data.keys()}
        try:
            one = Subject.of(ScanState.model_validate(kept))
        except ValueError:
            logger.warning("subjects: scan %s is not readable", ref.scan_id)
            continue
        one.scans = {ref.scan_id: one.changed_at}
        if one.signs:
            same = _same(one, every)
            every = [*(s for s in every if s not in same), _join([*same, one])]
    for subject in every:
        _write(subject)
    return every


def everyone() -> list[Subject]:
    with alone():
        return _every()


@contextmanager
def edit(state: ScanState) -> Iterator[Subject]:
    """The file of the person of this scan. It is saved at the end."""
    with alone():
        same = _same(Subject.of(state), _every())
        subject = _join(same)
        yield subject
        subject.changed_at = datetime.now(timezone.utc)
        _write(subject)
        for other in same[1:]:
            (_folder() / f"{other.id}.json").unlink()


def person_of(state: ScanState) -> Subject:
    """What is known about the person of this scan. A change to it is not saved."""
    with alone():
        return _join(_same(Subject.of(state), _every()))


def last_scan(state: ScanState) -> dict:
    """The last scan of the same person before this one, or {}."""
    scans = person_of(state).scans
    for scan_id in sorted(scans, key=lambda x: scans[x], reverse=True):
        if scans[scan_id] < state.scanned_at and repository.scan_path(scan_id):
            return repository.load_scan_state(scan_id)
    return {}


def not_searched(old: dict, state: ScanState) -> set[str]:
    """The identifiers of an ``old`` scan that this scan does not search."""
    place = ("location_city", "location_state", "location_zip")
    moved = any((old.get(k) or "") != (getattr(state, k) or "") for k in place)
    now = {s.value.lower() for s in state.selectors if not (moved and s.kind == "name")}
    gone: set[str] = set()
    # the identifiers of the user come before those that the scan derived
    for selector in old.get("selectors") or []:
        value = selector["value"].lower()
        given = selector.get("origin") == "input"
        if value not in now and (given or selector["derived_from"].lower() in gone):
            gone.add(value)
    return gone


def scans_of(scan_id: str) -> set[str]:
    """All scans of the person of this scan. An old company scan also has its staff."""
    everyone()
    same = {scan_id}
    for path in repository.output_dir().glob("*subjects/*.json"):
        scans = json.loads(path.read_text())["scans"]
        same |= scans.keys() if scan_id in scans else set()
    found = {x for x in same if repository.scan_path(x)}
    staff = [repository.load_scan_state(x).get("staff") or [] for x in found]
    return found | {
        x["scan_id"] for row in staff for x in row if repository.scan_path(x["scan_id"])
    }


def forget(scan_ids: set[str]) -> None:
    """Delete these scans, and the file of each person who has no other scan."""
    everyone()
    with alone():
        for scan_id in scan_ids:
            repository.delete(scan_id)
        for path in repository.output_dir().glob("*subjects/*.json"):
            subject = Subject.model_validate_json(path.read_text())
            if not scan_ids & subject.scans.keys():
                continue
            left = {k: v for k, v in subject.scans.items() if repository.scan_path(k)}
            if left:
                subject.scans = left
                repository.write(path, subject.model_dump_json(indent=2))
            else:
                path.unlink()
