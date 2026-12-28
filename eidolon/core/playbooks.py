"""A playbook: how a person leaves one people-search site.

The head has the facts that a program needs, and the text has the steps.
"""

from __future__ import annotations

import hashlib
import tomllib
from datetime import date
from functools import lru_cache
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from eidolon.utils import PACKAGE_DIR

SITES = PACKAGE_DIR / "skills" / "broker-optout" / "sites"

Domain = Annotated[str, Field(pattern=r"^([a-z0-9-]+\.)+[a-z]{2,}$")]
Link = Annotated[str, Field(pattern=r"^https://\S+$")]
Text = Annotated[str, Field(min_length=1)]
#: auto: the agent does all of it after the approval; confirm: it also opens a link
#: from the mailbox; assist: the user does a check, a call or a login;
#: broken: the site does not work now; unknown: nobody visited the site yet
Level = Literal["auto", "confirm", "assist", "broken", "unknown"]
#: what a form can get. An ID, a payment and a password are not in this list
Need = Literal[
    "page link",
    "name",
    "other names",
    "email",
    "phone",
    "address",
    "city",
    "state",
    "zip",
    "birth date",
    "account",
]


class Playbook(BaseModel):
    model_config = ConfigDict(extra="forbid")

    site: Domain
    name: Text
    #: the other sites that this request also leaves
    covers: list[Domain] = []
    level: Level
    #: the worst thing that the site shows or sells
    harm: Literal["address", "phone", "credit", "marketing"]
    way: Literal["form", "email", "phone"]
    #: the link of a search. {dashed}, {slug}, {quoted} and {near} are the person
    search: Link | Literal[""] = ""
    optout: Link
    #: the only domains that a step or a link in an email can lead to
    domains: list[Domain] = Field(min_length=1)
    #: who sends the confirmation
    mail_from: list[Domain] = []
    needs: list[Need] = []
    #: the end that proves the request. An update never changes it
    goal: Text
    #: what the site shows after a request that worked
    confirmation: str = ""
    confirm_by: Literal["", "page", "email link", "email code", "phone call"] = ""
    records: Literal["one at a time", "all at once"] = "one at a time"
    #: how long the link in the email works
    link_minutes: int | None = Field(default=None, gt=0)
    #: when a new search can prove the request
    days: int = Field(gt=0)
    #: the last visit, and the last request that a new search proved
    checked: date | Literal[""] = ""
    worked: date | Literal[""] = ""
    references: list[Link] = []
    steps: Text

    @model_validator(mode="after")
    def _visited(self) -> Playbook:
        if self.level in ("auto", "confirm", "assist"):
            missing = [x for x in ("checked", "needs") if not getattr(self, x)]
            if self.level == "confirm" and not self.mail_from:
                missing.append("mail_from")
            if missing:
                raise ValueError(f"{self.site} needs {', '.join(missing)}")
        return self


def read(text: str) -> Playbook:
    """The playbook of a file: a TOML head between two lines of +++, and the steps."""
    start, head, steps = text.split("+++\n", 2)
    if start:
        raise ValueError("a playbook starts with +++")
    return Playbook(**tomllib.loads(head), steps=steps.strip())


@lru_cache
def playbooks() -> dict[str, Playbook]:
    """Each site and each site that a request covers, with its playbook."""
    out: dict[str, Playbook] = {}
    for file in sorted(SITES.glob("*.md")):
        if file.name == "README.md":
            continue
        playbook = read(file.read_text())
        if playbook.site != file.stem:
            raise ValueError(f"{file.name} has the site {playbook.site}")
        for domain in (playbook.site, *playbook.covers):
            if out.setdefault(domain, playbook) is not playbook:
                raise ValueError(f"two playbooks have {domain}")
    return out


def playbook_of(host: str) -> Playbook | None:
    """The playbook of a site, of one of its clones, or of a part such as www."""
    parts = host.lower().split(".")
    names = (".".join(parts[i:]) for i in range(len(parts) - 1))
    return next((p for x in names if (p := playbooks().get(x))), None)


def text_of(site: str) -> str:
    """The file of the playbook of a site or of its clone."""
    if not (playbook := playbook_of(site)):
        raise ValueError(f"there is no playbook for {site!r}")
    return (SITES / f"{playbook.site}.md").read_text()


def version(site: str) -> str:
    """Changes with each change of the playbook."""
    return hashlib.sha256(text_of(site).encode()).hexdigest()[:8]
