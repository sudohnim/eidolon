"""What happened with each page of a person on a people-search site."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from datetime import date, datetime, timedelta, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field

from eidolon.core.findings import BrokerExposure, BrokerRecord, Confidence
from eidolon.core.pages import SOURCE
from eidolon.core.playbooks import playbook_of
from eidolon.core.request import decision_key
from eidolon.core.state import ScanState

SiteStatus = Literal[
    "not searched",
    "not found",
    "undecided",
    "found",
    "approved",
    "sent",
    "confirmed",
    "gone",
    "back",
    "refused",
    "broken",
]
#: what an agent can record. ``needs user`` is no status: the page keeps its own
Result = Literal[
    "found",
    "not found",
    "sent",
    "confirmed",
    "gone",
    "refused",
    "broken",
    "needs user",
]
#: what can follow each status of a page
FOLLOWS: dict[SiteStatus, tuple[SiteStatus, ...]] = {
    "undecided": ("undecided", "found", "gone"),
    "found": ("undecided", "found", "approved", "broken", "gone"),
    "approved": ("approved", "found", "sent", "refused", "broken", "gone"),
    "sent": ("confirmed", "refused", "broken", "gone", "back"),
    "confirmed": ("refused", "gone", "back"),
    "gone": ("gone", "back"),
    "back": ("back", "approved", "broken", "gone"),
    "refused": ("approved", "gone"),
    "broken": ("undecided", "found", "approved", "broken", "gone"),
}
#: what the user sees for the statuses of a page
SHOWN: dict[str, tuple[SiteStatus, ...]] = {
    "yours?": ("undecided",),
    "ready": ("found", "approved", "back", "broken"),
    "sent": ("sent", "confirmed"),
    "refused": ("refused",),
    "gone": ("gone",),
}
#: what a search on a site can give
SEARCHED: tuple[SiteStatus, ...] = ("found", "not found", "broken")
#: the sites buy new data, so each one gets a new search after this time
SEARCH_AGAIN = 120


class OptOut(BaseModel):
    """One page of the person, or without a page the search on the site."""

    site: str
    page: str = ""
    status: SiteStatus = "not searched"
    changed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    #: the day of the next search
    check_on: date | None = None
    #: the version of the playbook that the user approved
    playbook: str = ""
    #: the names of the fields, and who gets them, that the user approved
    fields: list[str] = []
    receivers: list[str] = []
    #: what the site said when it refused
    reason: str = ""
    #: the site needs a person, or the user left the page out
    by_user: bool = False
    #: since when a search does not show it, until the user says that it is gone
    missing: datetime | None = None
    #: when eidolon-browser opened the page, and it did not have the name
    absent: datetime | None = None
    #: the needs of the form that the user did not say
    lacks: list[str] = Field(default=[], exclude=True)

    @property
    def shown(self) -> str:
        """The state as the user sees it."""
        if not self.page:
            return "no page" if self.status == "not found" else "to search"
        return next(word for word, every in SHOWN.items() if self.status in every)

    @property
    def no_record(self) -> bool:
        """The site knows nobody with the details of the request."""
        return self.status == "refused" and "no record" in self.reason.lower()

    @property
    def key(self) -> tuple[str, str]:
        return self.site, self.page

    def to(self, status: SiteStatus, days: int = SEARCH_AGAIN, **more: Any) -> OptOut:
        """The next status. ``days`` is how long the site needs for a request."""
        possible = FOLLOWS[self.status] if self.page else SEARCHED
        if status not in possible:
            raise ValueError(
                f"{self.page or self.site} is {self.status!r}, so it cannot become "
                f"{status!r}. Possible: {', '.join(possible)}"
            )
        waits = {"sent": days, "confirmed": days}
        waits |= {"not found": SEARCH_AGAIN, "gone": SEARCH_AGAIN}
        look = date.today() + timedelta(days=waits.get(status, 0))
        update = {
            "status": status,
            "changed_at": datetime.now(timezone.utc),
            "check_on": look if status in waits else None,
            "reason": "",
            "by_user": False,
            "missing": None,
            "absent": None,
        }
        return self.model_copy(update=update | more)

    def without(self, since: datetime) -> OptOut:
        """A search does not show it. Without a note, the user says if it is gone."""
        if self.absent and self.absent > self.changed_at:
            return self.to("gone")
        return self.model_copy(update={"missing": self.missing or since})

    @property
    def day(self) -> date:
        return self.changed_at.astimezone().date()


def seen_pages(state: ScanState) -> list[tuple[OptOut, BrokerRecord, bool]]:
    """The pages in the results of the scan, what each one shows, and if a person
    looked at it in a browser."""
    out = []
    for f in state.findings_of(BrokerExposure):
        playbook = playbook_of(f.domain)
        if not playbook or f.payload.get("other_person"):
            continue
        # the user said so, or the name, the age and the city agree
        sure = f.confidence == Confidence.CONFIRMED or f.payload.get("clear")
        for record in f.records or [BrokerRecord()]:
            page = OptOut(
                site=playbook.site,
                page=record.url or f.domain,
                status="found" if sure else "undecided",
                changed_at=f.provenance.retrieved_at or state.scanned_at,
            )
            out.append((page, record, f.sources == [SOURCE]))
    return out


def _now(was: OptOut | None, seen: OptOut, by_person: bool) -> OptOut:
    """The state of a page that the results show."""
    if was is None:
        return seen
    if was.status in ("undecided", "found"):
        if was.status != seen.status:
            return seen
        missing = None if seen.changed_at > was.changed_at else was.missing
        return seen.model_copy(update={"by_user": was.by_user, "missing": missing})
    # a page of the browser has a day, and no time
    day = seen.changed_at.date()
    newer = day > was.day if by_person else seen.changed_at > was.changed_at
    if was.status == "gone":
        return was.to("back") if newer else was
    late = was.check_on and was.check_on <= day
    return was.to("back") if was.status in ("sent", "confirmed") and late else was


def pages_of(state: ScanState, past: list[OptOut]) -> list[OptOut]:
    """The state of each page of the person, from the results and from the past."""
    known = {decision_key(x.page): x for x in past if x.page and playbook_of(x.site)}
    others = {decision_key(x) for x in state.not_mine}
    out = [
        _now(known.pop(decision_key(seen.page), None), seen, by_person)
        for seen, _, by_person in seen_pages(state)
    ]
    return out + [
        was
        for key, was in known.items()
        if key not in others and was.status not in ("undecided", "found")
    ]


def numbers(pages: Iterable[OptOut]) -> dict[str, int]:
    """How many pages the user sees in each state."""
    count = Counter(p.shown for p in pages)
    return {word: count[word] for word in SHOWN if count[word]}
