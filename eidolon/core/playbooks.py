"""A playbook: how a person leaves one people-search site.

The head has the facts that a program needs, and the text has the steps.
"""

from __future__ import annotations

import hashlib
import re
import tomllib
from collections.abc import Iterable
from datetime import date
from functools import lru_cache
from typing import Annotated, Literal, get_args
from urllib.parse import unquote, urlsplit
from xml.sax.saxutils import quoteattr

from pydantic import BaseModel, ConfigDict, Field, model_validator

from eidolon.utils import PACKAGE_DIR

#: they count the clicks, and the link has its real target in its path
MAIL_SERVICES = ("pstmrk.it", "awstrack.me")
#: a link that works this many minutes can wait for the user
LONG = 24 * 60
SITES = PACKAGE_DIR / "skills" / "broker-optout" / "sites"

Domain = Annotated[str, Field(pattern=r"^([a-z0-9-]+\.)+[a-z]{2,}$")]
Link = Annotated[str, Field(pattern=r"^https://\S+$")]
Text = Annotated[str, Field(min_length=1)]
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
    "age",
    "account",
]
#: what no text of a playbook can ask for
_FORBIDDEN = re.compile(
    r"\b(IDs?|passports?|licen[cs]es?|social[- ]security|SSN|tax|bank\w*|IBAN|"
    r"(credit |debit )?cards?|pay(s|ments?)?|passwords?|PIN|passcodes?|selfies?)\b",
    re.I,
)
#: the only way to name one of them
_STOP = ": stop, and ask the user."


class Playbook(BaseModel):
    model_config = ConfigDict(extra="forbid")

    site: Domain
    name: Text
    #: the other sites that this request also leaves
    covers: list[Domain] = []
    #: the site has only people of these states, such as "oh"
    states: list[Annotated[str, Field(pattern=r"^[a-z]{2}$")]] = []
    #: why no request works on this site now
    broken: str = ""
    #: the worst thing that the site shows or sells
    harm: Literal["address", "phone", "credit", "marketing"]
    way: Literal["form", "email", "phone"]
    #: the link of a search. README.md explains the words in braces
    search: Link | Literal[""] = ""
    optout: Link
    #: who gets the request, if the way is an email
    write_to: str = Field(default="", pattern=r"^([\w.+-]+@([a-z0-9-]+\.)+[a-z]{2,})?$")
    #: the only domains that a step or a link in an email can lead to
    domains: list[Domain] = Field(min_length=1)
    #: who sends the confirmation
    mail_from: list[Domain] = []
    needs: list[Need] = []
    #: if the form shows a check for a person, or "" if nobody saw it
    person_check: Literal["never", "sometimes", "always", ""] = ""
    #: the end that proves the request. An update never changes it
    goal: Text
    #: what the site shows after a request that worked
    confirmation: str = ""
    confirm_by: Literal["", "page", "email link", "email code", "phone call"] = ""
    #: how long the link in the email works
    link_minutes: int | None = Field(default=None, gt=0)
    #: when a new search can prove the request
    days: int = Field(gt=0)
    #: the last visit, and the last request that a new search proved
    checked: date | Literal[""] = ""
    worked: date | Literal[""] = ""
    references: list[Link] = []
    #: another site with the same form. ``steps`` has only what is different
    steps_of: Domain | Literal[""] = ""
    steps: Text

    @model_validator(mode="after")
    def _visited(self) -> Playbook:
        seen = self.checked or self.person_check
        missing = [x for x in ("checked", "needs") if not getattr(self, x)]
        if seen and missing and not self.broken:
            raise ValueError(f"{self.site} needs {', '.join(missing)}")
        texts = (self.steps, self.goal, self.confirmation)
        if asked := [x for text in texts for x in forbidden(text)]:
            raise ValueError(f"{self.site} asks for a forbidden value: {asked[0]}")
        if (self.way == "email") != bool(self.write_to):
            raise ValueError(f"{self.site} needs write_to only for the way email")
        receiver = self.write_to.partition("@")[2]
        if receiver and not _within(receiver, self.domains):
            raise ValueError(f"write_to of {self.site} is not in its domains")
        return self

    @property
    def own(self) -> list[str]:
        """The domains of the site, without the services that send its emails."""
        return [x for x in self.domains if x not in MAIL_SERVICES]

    @property
    def can_wait(self) -> bool:
        """If the user can confirm the request later on."""
        if self.confirm_by == "email link":
            return (self.link_minutes or 0) >= LONG
        return self.confirm_by in ("", "page")

    @property
    def alone(self) -> bool:
        """If an agent can try the whole request without the user, after their OK."""
        known = self.checked and not self.broken and "account" not in self.needs
        form = self.way == "form" and self.person_check != "always"
        return bool(known and form and self.can_wait)

    def owns(self, url: str) -> bool:
        """If a page or a form is on the site, with https."""
        parts = urlsplit(url)
        return parts.scheme == "https" and _within(parts.hostname or "", self.own)


def forbidden(text: str) -> list[str]:
    """The sentences that name an ID, a payment or a password, and do not stop."""
    lines = re.sub(r"https://\S+", "", text).splitlines()
    sentences = [x for line in lines for x in re.split(r"(?<=[.!?])\s+", line)]
    return [x for x in sentences if _FORBIDDEN.search(x) and not x.endswith(_STOP)]


def read(text: str) -> Playbook:
    """The playbook of a file: a TOML head between two lines of +++, and the steps."""
    start, head, steps = text.split("+++\n", 2)
    if start:
        raise ValueError("a playbook starts with +++")
    return Playbook(**tomllib.loads(head), steps=steps.strip())


@lru_cache
def playbooks() -> dict[str, Playbook]:
    """Each site and each site that a request covers, with its playbook."""
    files: dict[str, Playbook] = {}
    for file in sorted(SITES.glob("*.md")):
        if file.name == "README.md":
            continue
        playbook = files[file.stem] = read(file.read_text())
        if playbook.site != file.stem:
            raise ValueError(f"{file.name} has the site {playbook.site}")
    out: dict[str, Playbook] = {}
    for playbook in files.values():
        if form := playbook.steps_of:
            if form not in files or files[form].steps_of:
                raise ValueError(f"steps_of of {playbook.site} is wrong: {form}")
        for domain in (playbook.site, *playbook.covers):
            if out.setdefault(domain, playbook) is not playbook:
                raise ValueError(f"two playbooks have {domain}")
    return out


def rank(playbook: Playbook) -> tuple[int, bool, int, str]:
    """The sites with an address first, then the ones that need nobody."""
    fields = Playbook.model_fields
    harms = get_args(fields["harm"].annotation)
    return (
        harms.index(playbook.harm),
        not playbook.alone,
        -len(playbook.covers),
        playbook.site,
    )


def playbook_of(host: str) -> Playbook | None:
    """The playbook of a site, of one of its clones, or of a part such as www."""
    parts = host.lower().split(".")
    names = (".".join(parts[i:]) for i in range(len(parts) - 1))
    return next((p for x in names if (p := playbooks().get(x))), None)


def steps_for(playbook: Playbook) -> dict[str, str]:
    """site -> steps: the ones of this playbook, then those of the form it shares."""
    form = playbooks().get(playbook.steps_of)
    return {x.site: x.steps for x in (playbook, form) if x}


def text_of(site: str) -> str:
    """The file of the playbook of a site or of its clone, with all its steps."""
    if not (playbook := playbook_of(site)):
        raise ValueError(f"there is no playbook for {site!r}")
    text = (SITES / f"{playbook.site}.md").read_text()
    shared = [x for s, x in steps_for(playbook).items() if s != playbook.site]
    return "\n".join([text, *(f"{x}\n" for x in shared)])


def version(site: str) -> str:
    """Changes with each change of the playbook."""
    return hashlib.sha256(text_of(site).encode()).hexdigest()[:8]


def link_problem(site: str, url: str) -> str:
    """Why a link in an email of a site is not safe to open, or "" if it is."""
    if not (playbook := playbook_of(site)):
        raise ValueError(f"there is no playbook for {site!r}")
    # a browser reads a backslash as a slash, and Python does not
    if re.search(r"[\\\s\x00-\x1f]", url) or not url.isascii():
        return "the link has a character that hides its target"
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").rstrip(".")
        if parts.scheme != "https" or parts.port not in (None, 443):
            return "the link does not use https"
    except ValueError:
        return "the link is not correct"
    if "@" in parts.netloc:
        return "the link hides its domain behind a name"
    if not _within(host, playbook.domains):
        return f"{host} is not in the playbook"
    targets = _targets(url[len("https://") + len(parts.netloc) :])
    if wrong := [x for x in targets if not _within(x, playbook.own)]:
        return f"the link leads to {wrong[0]}, which is not in the playbook"
    if _within(host, MAIL_SERVICES) and not targets:
        return f"{host} is a mail service, and the link does not show its target"
    return ""


def _within(host: str, domains: Iterable[str]) -> bool:
    return any(host == x or host.endswith(f".{x}") for x in domains)


def _targets(rest: str) -> list[str]:
    """The domains in the path and the query of a link."""
    for _ in range(3):
        rest = unquote(rest).replace("\\", "/")
    # with a scheme anywhere, and without one where a value starts
    named = r"(?:[a-z][a-z0-9+.-]*:)?//+(?:[^/?#&@]*@)?([^/?#&:\\]+)"
    # optout.php is a file, and no domain ends like this
    file = r"(?![\w.-]*\.(?:php|aspx?|html?|jsp|cfm)(?![\w.-]))"
    bare = rf"[/=]{file}((?:[a-z0-9-]+\.)+[a-z]{{2,}})(?=[/?#&:]|$)"
    found = re.findall(f"{named}|{bare}", rest.lower())
    return [a or b for a, b in found]


def mail_filters(to: str) -> str:
    """A file for Gmail that forwards only the mail of the sites. It keeps each
    message in the inbox."""
    if not re.fullmatch(r"[^@\s]+@([\w-]+\.)+[a-z]{2,}", to, re.I):
        raise ValueError("give one email address")
    senders = sorted({x for p in playbooks().values() for x in p.mail_from})
    groups = [""]
    for sender in senders:
        longer = f"{groups[-1]} OR {sender}" if groups[-1] else sender
        groups = [*groups[:-1], longer] if len(longer) <= 1000 else [*groups, sender]
    entries = "".join(
        "  <entry>\n    <category term='filter'/>\n    <title>Mail Filter</title>\n"
        f"    <apps:property name='from' value={quoteattr(group)}/>\n"
        f"    <apps:property name='forwardTo' value={quoteattr(to)}/>\n  </entry>\n"
        for group in groups
        if group
    )
    return (
        "<?xml version='1.0' encoding='UTF-8'?>\n"
        "<feed xmlns='http://www.w3.org/2005/Atom' "
        "xmlns:apps='http://schemas.google.com/apps/2006'>\n"
        f"  <title>Mail Filters</title>\n{entries}</feed>\n"
    )
