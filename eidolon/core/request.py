"""Who to scan, and what the user says about them.

The CLI and the MCP server make a ``ScanRequest``. A wrong value gives
an error before the scan starts.
"""

from __future__ import annotations

import re
from typing import Annotated

from pydantic import (
    AfterValidator,
    Field,
    ValidationError,
    model_validator,
)

from eidolon.core.details import Details
from eidolon.core.domains import domain_of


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

    @model_validator(mode="after")
    def _check(self) -> ScanRequest:
        self.check()
        return self


def problems(error: ValidationError) -> str:
    """What is wrong with a request, one part for each field."""
    parts = []
    for e in error.errors(include_url=False):
        where = ".".join(str(x) for x in e["loc"])
        text = e["msg"].removeprefix("Value error, ")
        parts.append(f"{where}: {text}" if where else text)
    return "; ".join(parts)
