"""What happened with each page of a person on a people-search site."""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field

from eidolon.core.playbooks import Domain, Need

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
#: what a search on a site can give
SEARCHED: tuple[SiteStatus, ...] = ("found", "not found", "broken")
#: the sites buy new data, so each one gets a new search after this time
SEARCH_AGAIN = 120


class Approval(BaseModel):
    """One request of a batch, as the user saw it."""

    page: str = Field(description="The link of the page, as get_run gives it")
    fields: list[Need] = Field(
        min_length=1, description="The names of the fields that the site gets"
    )
    receivers: list[Domain] = Field(
        min_length=1, description="The domains that get the data"
    )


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
        }
        return self.model_copy(update=update | more)
