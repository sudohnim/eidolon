"""A leak: what a stranger can see, the proof, and the change that stops it."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import date, timedelta
from typing import Annotated, Any, Literal

from pydantic import BaseModel, BeforeValidator

from eidolon.core.findings import Confidence, Severity
from eidolon.utils import counted

#: a file in eidolon/skills/close-leaks/, or what comes before each fix
Skill = Literal[
    "confirm-identity",
    "broker-optout",
    "profile-cleanup",
    "account-delete",
    "search-removal",
    "breach-response",
    "public-record",
]
#: undecided: it can be about another person; done: a new scan must prove it;
#: unchecked: a source gave no answer; accepted: the user does not want to change it
Status = Literal["open", "undecided", "unchecked", "done", "accepted", "closed"]
DoneBy = Literal["the user", "the agent, after the OK of the user"]
AGENT: DoneBy = "the agent, after the OK of the user"
#: what a user can say about a leak
ANSWERS = ("open", "done", "accepted")
_ORDER: list[Status] = ["open", "undecided", "unchecked", "done", "accepted", "closed"]
#: what the results say now about a leak of the list before
Seen = Literal[
    "shown",
    "copied",
    "again",
    "unsure",
    "gone",
    "unknown",
    "covered",
    "a stranger",
    "not scanned",
]
#: the next status, for each status in _ORDER; None: the leak leaves the list
NEXT: dict[Seen, tuple[Status | None, ...]] = {
    "shown": ("open", "open", "open", "done", "accepted", "open"),
    # only an earlier scan shows it, because its source failed now
    "copied": ("unchecked", "unchecked", "unchecked", "done", "accepted", "unchecked"),
    # the change did not remove it
    "again": ("open", "open", "open", "open", "accepted", "open"),
    "unsure": ("undecided",) * 6,
    "gone": ("closed", None, "closed", "closed", "closed", "closed"),
    "unknown": ("unchecked", None, "unchecked", "done", "accepted", "closed"),
    # another leak of the list shows the same pages
    "covered": (None, None, None, None, None, "closed"),
    "a stranger": (None,) * 6,
    "not scanned": (None, None, "unchecked", "done", "accepted", "closed"),
}


def next_status(before: Status, seen: Seen) -> Status | None:
    return NEXT[seen][_ORDER.index(before)]


class Proof(BaseModel):
    text: str
    url: str = ""


class LeakFix(BaseModel):
    """The change, and the skill that does it."""

    skill: Skill
    title: str
    how: str = ""
    #: what the skill needs, such as the page, the form and the facts to remove
    inputs: dict[str, str | list[str]] = {}
    done_by: DoneBy = "the user"
    #: 0 is the easiest
    effort: int = 2
    #: when a new scan can prove the change; None: no scan can
    days: int | None = None


class Leak(BaseModel):
    id: str
    leak: str
    #: what a stranger can do with it
    harm: str = ""
    proof: list[Proof] = []
    is_it_you: Confidence = Confidence.CONFIRMED
    status: Status = "open"
    severity: Severity = Severity.MEDIUM
    fix: LeakFix
    #: the results that show it, their sources, and what these searched for
    pages: list[str] = []
    sources: list[str] = []
    searched: list[str] = []
    done_on: str = ""
    check_on: str = ""
    closed_on: str = ""
    #: it was gone before, or the change did not remove it
    back: bool = False

    def answered(self, status: str) -> Leak:
        """The leak after an answer of the user."""
        if status not in ANSWERS:
            raise ValueError(f"the status must be one of {', '.join(ANSWERS)}")
        today, days = date.today(), self.fix.days
        done = status == "done"
        look = done and days is not None
        return self.model_copy(
            update={
                "status": status,
                "done_on": today.isoformat() if done else "",
                "check_on": f"{today + timedelta(days=days or 0)}" if look else "",
                "closed_on": "",
            }
        )


def _without_paths(rows: list[Any]) -> list[Any]:
    """A leak of an older version can be a path between pages. The next scan finds
    its page again."""
    return [x for x in rows if not (isinstance(x, dict) and x.get("paths"))]


SavedLeaks = Annotated[list[Leak], BeforeValidator(_without_paths)]


def progress(leaks: Iterable[Leak]) -> str:
    """5 of 12 leaks closed. It counts only the leaks that the user wants to close."""
    states = [x.status for x in leaks if x.status not in ("undecided", "accepted")]
    count = f"{states.count('closed')} of {counted(len(states), 'leak')} closed"
    return count if states else ""


def in_order(leaks: Iterable[Leak]) -> list[Leak]:
    """Critical first, then the easiest."""
    severities = list(Severity)
    return sorted(
        leaks,
        key=lambda x: (
            _ORDER.index(x.status),
            x.severity != Severity.CRITICAL,
            x.fix.effort,
            severities.index(x.severity),
            x.fix.title,
        ),
    )
