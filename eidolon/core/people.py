"""One folder for each person: the details, what the user said, the requests and the
scans. Nothing outside of it has the data of the person.
"""

from __future__ import annotations

import json
import logging
import shutil
import sqlite3
import threading
import uuid
from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path

from pydantic import BaseModel, Field

from eidolon.core import repository
from eidolon.core.leaks import Leak
from eidolon.core.names import given_names, name_words
from eidolon.core.optout import OptOut, pages_of
from eidolon.core.pages import SeenPage
from eidolon.core.places import WHOLE_CITY, state_code
from eidolon.core.request import Details, ScanRequest, decision_key
from eidolon.core.state import HideKind, KnownFacts, ScanState

logger = logging.getLogger(__name__)

#: the file in the folder of a person, next to the scans
_FILE = "person.json"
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


class Person(BaseModel):
    #: the name of the folder
    id: str = ""
    changed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    #: "email:jane@b.com": a request with the same sign is about the same person
    signs: list[str] = []
    #: who it is, as in the last request
    details: Details = Details()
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

    @classmethod
    def of(cls, request: ScanRequest) -> Person:
        """What one request says."""
        said = {"mine", "not_mine", "orgs", "hide", "start_from"}
        return cls(
            signs=sorted(_signs(request)),
            details=Details(**request.model_dump(include=set(Details.model_fields))),
            known=request.known,
            **request.model_dump(include=said),
        )

    def add(self, newer: Person) -> None:
        """Take over what is newer. The last answer about a page counts."""
        no = {decision_key(x) for x in newer.not_mine}
        said = no | {decision_key(x) for x in newer.mine}

        def keep(old: list[str], against: set[str], new: list[str]) -> list[str]:
            left = [x for x in old if decision_key(x) not in against]
            return list(dict.fromkeys([*left, *new]))

        if newer.signs:
            self.details = newer.details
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

    @property
    def label(self) -> str:
        """What the user sees: "Jane Doe, Albany, NY"."""
        given = self.details
        place = filter(None, (given.city, given.state or given.zip_code))
        named = ", ".join([given.name, *place]) if given.name else ""
        return named or given.email or given.phone or given.username or self.id


def _signs(given: Details) -> set[str]:
    """What tells this person from another one."""
    city = (given.city or "").strip().lower()
    city = "new york" if city in WHOLE_CITY else city
    region = (given.state or "").strip().lower()
    region = state_code(region) or region
    places = [given.zip_code, f"{city}, {region}" if city else ""]
    places = [p for p in places if p] or [region] * bool(region)
    exact = {k: getattr(given, k) for k in ("email", "phone", "username")}
    out = {f"{kind}:{value.lower()}" for kind, value in exact.items() if value}
    name = " ".join(name_words(given.name or ""))
    return out | {f"home:{name}, {place}" for place in places if name}


def _apart(a: KnownFacts, b: KnownFacts) -> bool:
    """Whether two people with one name and one place are not the same."""
    years = {x.birth_year for x in (a, b)} - {None}
    short, long = sorted((x.middle_name.lower() for x in (a, b)), key=len)
    return len(years) > 1 or not long.startswith(short)


def _first_names(person: Person) -> set[str]:
    signs = (s.removeprefix("home:") for s in person.signs if s.startswith("home:"))
    return {sign.split(",")[0].split(" ")[0] for sign in signs}


def _two_people(a: Person, b: Person) -> bool:
    """Whether the first names differ. A family can share a phone or an email."""
    ours, theirs = _first_names(a), _first_names(b)
    return bool(ours and theirs) and not any(
        y in given_names(x) or x[:1] == y[:1] and 1 in (len(x), len(y))
        for x in ours
        for y in theirs
    )


def _same(one: Person, every: list[Person]) -> list[Person]:
    """The files about the same person, the oldest first."""
    exact: list[Person] = []
    near: list[Person] = []
    for person in sorted(every, key=lambda p: p.changed_at, reverse=True):
        shared = set(one.signs) & set(person.signs)
        if any(not s.startswith("home:") for s in shared):
            # a request with only the shared phone belongs to the newest of them
            if not any(_two_people(person, p) for p in (one, *exact)):
                exact.append(person)
        elif shared:
            near.append(person)
    for person in near:
        if not any(_apart(person.known, p.known) for p in (one, *exact)):
            exact.append(person)
    return sorted(exact, key=lambda p: p.changed_at)


def everyone() -> list[Person]:
    with alone():
        _move_old_files()
        folders = repository.output_dir().glob("people/*/")
        return [load(folder.name) for folder in sorted(folders)]


def load(person: str) -> Person:
    """What is known about a person. A change to it is not saved."""
    path = repository.folder(person) / _FILE
    data = json.loads(path.read_text()) if path.exists() else {}
    return Person.model_validate(data | {"id": person})


def _write(person: Person) -> None:
    text = person.model_dump_json(indent=2, exclude={"id"})
    repository.write(repository.folder(person.id) / _FILE, text)


def named(person: str = "") -> Person:
    """The person with this id or name. Nobody has to name the only person."""
    every, text = everyone(), person.strip().lower()
    found = [p for p in every if text in ("", p.id)]
    found = found or [p for p in every if text in p.label.lower()]
    if len(found) == 1:
        return found[0]
    if not every:
        raise ValueError("there is no person yet: start with a scan")
    problem = "name the person" if found else f"there is no person {person!r}"
    known = sorted(found or every, key=lambda p: p.label)
    rows = [f"  {p.id}  {p.label}" for p in known]
    raise ValueError("\n".join([f"{problem}. Eidolon knows:", *rows]))


def hint(person: str) -> str:
    """The id in a command for the user, or "" for the only person."""
    return f" {person}" * (len(everyone()) > 1)


@contextmanager
def edit(person: str) -> Iterator[Person]:
    """The file of a person. It is saved at the end."""
    with alone():
        # a scan can end after the user deletes the person
        if not repository.folder(person).exists():
            raise FileNotFoundError("the user deleted this person")
        one = load(person)
        yield one
        one.changed_at = datetime.now(timezone.utc)
        _write(one)


def remember(request: ScanRequest) -> Person:
    """Keep what the user said, in the folder of this person or in a new one."""
    with alone():
        new = Person.of(request)
        first = Person(id=uuid.uuid4().hex[:8])
        person, *others = _same(new, everyone()) or [first]
        for other in (*others, new):
            person.add(other)
        person.changed_at = new.changed_at
        _write(person)
        for other in others:
            _join(person.id, other.id)
        return person


def _join(person: str, other: str) -> None:
    """Move the files of a person who has two folders."""
    for path in sorted(repository.folder(other).iterdir()):
        if not (now := repository.folder(person) / path.name).exists():
            path.rename(now)
    delete(other)


def delete(person: str) -> None:
    """Remove all data of a person."""
    with alone():
        repository.forget(person)
        shutil.rmtree(repository.folder(person))


def requests_of(state: ScanState) -> list[OptOut]:
    """The state of each page of the person on a people-search site."""
    return pages_of(state, load(state.person).optouts)


def _move_old_files() -> None:
    """Before 2027, a person had a file in the folder ``subjects``."""
    for path in repository.output_dir().glob("subjects/*.json"):
        try:
            _move(path)
        except (KeyError, ValueError) as exc:
            logger.warning("people: an old file stays - %s", type(exc).__name__)


def _move(path: Path) -> None:
    old = json.loads(path.read_text())
    moves: dict[Path, str] = {}
    newest: dict = {}
    for scan, time in sorted(old["scans"].items(), key=lambda x: x[1]):
        name = repository.file_name(datetime.fromisoformat(time))
        # an older version also wrote reports next to the scan
        for file in path.parent.parent.glob(f"*_{scan}[._]*"):
            moves[file] = name.replace(".json", file.name.partition(scan)[2])
            if file.suffix == ".json":
                newest = json.loads(file.read_text()) | {"scanned_at": time}
                repository.write(file, json.dumps(newest, indent=2))
    given = {x["type"]: x["value"] for x in newest.get("classifications", [])}
    place = {"city": "city", "state": "state", "zip_code": "zip"}
    given |= {field: newest.get(f"location_{x}") for field, x in place.items()}
    person = Person.model_validate(old | {"details": given})
    folder = repository.folder(person.id)
    # the last start can end in the middle of this
    if not (folder / _FILE).exists():
        _write(person)
    for file, name in moves.items():
        file.rename(folder / name)
    path.unlink()
