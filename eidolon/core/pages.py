"""The pages that the user, or the agent of the user, opened in a browser.

The sites that sell pages about people refuse a program. A page that a person
opened counts as a result, and the matching decides who it is about.
"""

from __future__ import annotations

from datetime import date, datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from pydantic import BaseModel, Field, field_validator

from eidolon.core.findings import (
    Account,
    BrokerExposure,
    BrokerRecord,
    Confidence,
    Finding,
    Provenance,
    Severity,
)
from eidolon.core.phones import e164
from eidolon.core.playbooks import Playbook, playbook_of
from eidolon.core.request import decision_key
from eidolon.core.state import Found, ScanState, SourceResult

SOURCE = "browser"


class SeenPage(BaseModel):
    """What one page shows about one person."""

    url: str = Field(max_length=500, description="The link of the page")
    name: str = Field(default="", max_length=100, description="The name on the page")
    age: str = Field(
        default="",
        max_length=40,
        description="With the month of birth if the page shows it, such as '41, born "
        "in March 1985'",
    )
    addresses: list[str] = Field(
        default=[],
        max_length=20,
        description="The current one first, such as '1 Oak St, Reno, NV 89501'",
    )
    phones: list[str] = Field(default=[], max_length=20)
    relatives: list[str] = Field(default=[], max_length=50)
    gone: bool = Field(
        default=False, description="The page does not open now, or shows nobody"
    )
    seen_on: date = Field(default_factory=date.today)

    @field_validator("url")
    @classmethod
    def _link(cls, value: str) -> str:
        parts = urlsplit(value.strip())
        if parts.scheme not in ("http", "https") or "." not in (parts.hostname or ""):
            raise ValueError("give the full link of the page")
        return value.strip()

    @property
    def site(self) -> Playbook | None:
        """The people-search site of this page, if it has a playbook."""
        return playbook_of(urlsplit(self.url).hostname or "")

    @property
    def key(self) -> str:
        page = decision_key(self.url)
        return f"broker:{page}" if self.site else f"account:{self.url.lower()}"

    def finding(self) -> Finding:
        phones = [x for p in self.phones if (x := e164(p))]
        common: dict[str, Any] = {
            "dedup_key": self.key,
            "sources": [SOURCE],
            "provenance": Provenance(
                source=SOURCE,
                retrieved_at=datetime.combine(
                    self.seen_on, datetime.min.time(), timezone.utc
                ),
            ),
        }
        if not self.site:
            shown = {
                "location": next(iter(self.addresses), ""),
                "phones": ", ".join(phones),
                "page": self.name,
            }
            return Account(
                **common,
                title="Website",
                platform="Website",
                url=self.url,
                severity=Severity.LOW,
                confidence=Confidence.UNVERIFIED,
                payload={"profile": {k: v for k, v in shown.items() if v}},
            )
        shows = {
            "name": self.name,
            "age": self.age,
            "address": self.addresses,
            "phone": phones,
            "relatives": self.relatives,
        }
        record = BrokerRecord(
            name=self.name,
            age=self.age,
            addresses=self.addresses,
            relatives=self.relatives,
            phones=phones,
            url=self.url,
        )
        host = "." + (urlsplit(self.url).hostname or "").lower()
        clones = (x for x in self.site.covers if host.endswith("." + x))
        domain = next(clones, self.site.site)
        name = self.site.name if domain == self.site.site else domain
        return BrokerExposure(
            **common,
            title=name,
            broker=name,
            domain=domain,
            opt_out_url=self.site.optout,
            severity=Severity.MEDIUM,
            confidence=Confidence.POSSIBLE,
            data_points=[k for k, v in shows.items() if v],
            records=[record],
        )


def with_pages(state: ScanState, pages: list[SeenPage]) -> tuple[ScanState, set[str]]:
    """The state with these pages among its results, and the results that they
    change. A page that is gone also leaves the result of another source."""
    if not pages:
        return state, set()
    found = state.found or Found(
        findings=[*state.findings, *state.rejected], selectors=state.selectors
    )
    now = {decision_key(p.url): p for p in pages}
    kept: list[Any] = []
    looked = {p.key for p in pages}
    every: list[Any] = [*found.findings]
    for f in every:
        if f.dedup_key in looked:
            continue
        if isinstance(f, BrokerExposure):
            left = [r for r in f.records if decision_key(r.url) not in now]
            if len(left) < len(f.records):
                looked.add(f.dedup_key)
                if not left:
                    continue
                f = f.model_copy(update={"records": left})
        kept.append(f)
    kept += [p.finding() for p in pages if not p.gone]
    result = SourceResult(name=SOURCE, summary=f"{len(pages)} pages")
    update: dict[str, Any] = {"results": state.results | {SOURCE: result}}
    if state.found:
        update["found"] = found.model_copy(update={"findings": kept})
    return state.model_copy(update=update | {"findings": kept}), looked
