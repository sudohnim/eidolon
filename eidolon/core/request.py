"""Who to scan, and what the user says about them.

The CLI, the MCP server and a batch make a ``ScanRequest``. A wrong value gives
an error before the scan starts.
"""

from __future__ import annotations

import re
from typing import Annotated

from pydantic import (
    AfterValidator,
    BeforeValidator,
    Field,
    ValidationError,
    model_validator,
)

from eidolon.core.details import (
    Details,
    clean_email,
    clean_name,
    clean_phone,
    clean_username,
)
from eidolon.core.domains import domain_of
from eidolon.core.state import HideKind


def _org(value: str) -> str:
    v = " ".join(value.split())
    v = domain_of(v) or re.sub(r"[^\w\s\-'.,&]", "", v).strip()
    if len(v) < 2:
        raise ValueError(f"company or website too short: {value!r}")
    return v


def normalize_decision(value: str) -> str:
    """A profile link or an address, as a report shows it."""
    v = value.strip()
    if not v or len(v) > 300 or "\n" in v or "\r" in v:
        raise ValueError(f"invalid profile link or address: {value!r}")
    return v


def decision_key(text: str) -> str:
    """The comparable form of a profile link, an address or an employer."""
    text = text.strip().lower()
    link = re.sub(r"^https?://(www\.)?", "", text)
    # a person can copy a link without "https://"
    if link != text or re.fullmatch(r"[\w-]+(\.[\w-]+)+/\S+", text):
        return link.rstrip("/")
    return " ".join(re.findall(r"[a-z0-9]+", text))


Decision = Annotated[str, AfterValidator(normalize_decision)]
Hide = Annotated[HideKind, BeforeValidator(lambda v: str(v).strip().lower())]


class ScanRequest(Details):
    """One person to scan. Give an email, a phone, a name or a username. A name
    alone also needs a city, a state or a zip code."""

    orgs: list[Annotated[str, AfterValidator(_org)]] = Field(
        default=[],
        description="Companies and websites that the USER confirmed as the person's "
        "own. A report names the candidates. Never add one yourself.",
    )
    mine: list[Decision] = Field(
        default=[],
        description="Profile links, addresses and employers from a report that the "
        "USER said are the person's. Later scans remember them.",
    )
    not_mine: list[Decision] = Field(
        default=[],
        description="Profile links, addresses and employers from a report that the "
        "USER said are another person's. Later scans remember them.",
    )
    hide: list[Hide] = Field(
        default=[],
        description="What the USER wants to keep private. The scan then finds the "
        "paths to it: see get_plan.",
    )
    start_from: list[str] = Field(
        default=[],
        description="The identifiers in this request that a stranger knows. "
        "Default: each one.",
    )

    @model_validator(mode="after")
    def _check(self) -> ScanRequest:
        self.check()
        self.start_from = [self._start(x) for x in self.start_from]
        return self

    def _start(self, fact: str) -> str:
        """The identifier of this request that the user means."""
        for clean, value in (
            (clean_email, self.email),
            (clean_phone, self.phone),
            (clean_name, self.name),
            (clean_username, self.username),
        ):
            try:
                if value and clean(fact).lower() == value.lower():
                    return value
            except ValueError:
                continue
        raise ValueError(f"the start must be an identifier of the scan: {fact!r}")


def problems(error: ValidationError) -> str:
    """What is wrong with a request, one part for each field."""
    parts = []
    for e in error.errors(include_url=False):
        where = ".".join(str(x) for x in e["loc"])
        text = e["msg"].removeprefix("Value error, ")
        parts.append(f"{where}: {text}" if where else text)
    return "; ".join(parts)
