"""Who to scan, and what the user says about them.

The CLI, the MCP server and a batch make a ``ScanRequest``. A wrong value gives
an error before the scan starts.
"""

from __future__ import annotations

import re
from datetime import date
from typing import Annotated, Any

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    ValidationError,
    model_validator,
)

from eidolon.core.domains import domain_of, registrable
from eidolon.core.places import similar_states, state_code
from eidolon.core.state import HideKind, InputClassification, KnownFacts, ScanState

_EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")


def is_email(value: str) -> bool:
    return bool(_EMAIL_RE.fullmatch(value))


def _words(value: str) -> str:
    """One space between words, and no signs that a name does not have."""
    return re.sub(r"[^\w\s\-']", "", " ".join(value.split()))


def _email(value: str) -> str:
    v = value.strip().lower()
    if not is_email(v):
        raise ValueError(f"invalid email address: {value!r}")
    return v


def _phone(value: str) -> str:
    digits = re.sub(r"[^\d+]", "", value)
    if len(re.sub(r"\D", "", digits)) < 7:
        raise ValueError(f"phone number too short: {value!r}")
    if not digits.startswith("+"):
        digits = f"+1{digits}" if len(digits) == 10 else f"+{digits}"
    return digits


def _name(value: str) -> str:
    if len(v := _words(value)) < 2:
        raise ValueError(f"name too short: {value!r}")
    return v


def _username(value: str) -> str:
    v = value.strip().lstrip("@")
    if not re.fullmatch(r"[\w.\-]{2,64}", v):
        raise ValueError(f"invalid username: {value!r}")
    return v


def _word(value: str) -> str:
    if not (v := _words(value)):
        raise ValueError(f"not a name: {value!r}")
    return v


def _state(value: str) -> str:
    """The code of a US state, or the name of another region."""
    if code := state_code(value):
        return code.upper()
    if names := similar_states(value):
        meant = " or ".join(names)
        raise ValueError(f"unknown state: {value!r}. Do you mean {meant}?")
    return _word(value)


def _zip(value: str) -> str:
    v = re.sub(r"\D", "", value)
    if len(v) not in (5, 9):
        raise ValueError(f"zip code must be 5 or 9 digits: {value!r}")
    return v[:5]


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


def normalize_fact(value: str) -> str:
    """An employer, a school, a place or a company."""
    v = " ".join(value.split())
    if not 2 <= len(v) <= 100:
        raise ValueError(f"not a valid name: {value!r}")
    return v


def normalize_domain(value: str) -> str:
    """The registered domain of a domain name or a URL."""
    if not (domain := registrable(domain_of(value))):
        raise ValueError(f"invalid domain: {value!r}")
    return domain


def _birth_year(value: int) -> int:
    if not 1900 <= value <= date.today().year:
        raise ValueError(f"birth year must have 4 digits: {value}")
    return value


Text = Annotated[str, AfterValidator(normalize_fact)]
Decision = Annotated[str, AfterValidator(normalize_decision)]
Hide = Annotated[HideKind, BeforeValidator(lambda v: str(v).strip().lower())]


class ScanRequest(BaseModel):
    """One person to scan. Give an email, a phone, a name or a username. A name
    alone also needs a city, a state or a zip code."""

    model_config = ConfigDict(extra="forbid")

    email: Annotated[str, AfterValidator(_email)] | None = None
    phone: Annotated[str, AfterValidator(_phone)] | None = None
    name: Annotated[str, AfterValidator(_name)] | None = Field(
        default=None, description="The full name"
    )
    username: Annotated[str, AfterValidator(_username)] | None = Field(
        default=None, description="A username that the person uses, without the @"
    )
    city: Annotated[str, AfterValidator(_word)] | None = None
    state: Annotated[str, AfterValidator(_state)] | None = Field(
        default=None, description="A state, such as CA or California"
    )
    zip_code: Annotated[str, AfterValidator(_zip)] | None = None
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
    employers: list[Text] = Field(
        default=[],
        description="Facts that the USER gave, such as this one, tell people with "
        "one name apart. No source gets them, and later scans remember them.",
    )
    schools: list[Text] = []
    past_places: list[Text] = Field(
        default=[], description="Earlier cities, states or countries"
    )
    middle_name: Annotated[str, AfterValidator(_word)] = Field(
        default="", description="The middle name, or its first letter"
    )
    birth_year: Annotated[int, AfterValidator(_birth_year)] | None = None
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

    @model_validator(mode="before")
    @classmethod
    def _drop_empty(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        return {k: v for k, v in data.items() if v or k not in cls.model_fields}

    @model_validator(mode="after")
    def _check(self) -> ScanRequest:
        exact = self.email or self.phone or self.username
        if not exact and not self.name:
            raise ValueError("give an email, a phone, a name or a username")
        if not exact and not (self.city or self.state or self.zip_code):
            raise ValueError("a name alone also needs a city, a state or a zip code")
        self.start_from = [self._start(x) for x in self.start_from]
        return self

    def _start(self, fact: str) -> str:
        """The identifier of this request that the user means."""
        for clean, value in (
            (_email, self.email),
            (_phone, self.phone),
            (_name, self.name),
            (_username, self.username),
        ):
            try:
                if value and clean(fact).lower() == value.lower():
                    return value
            except ValueError:
                continue
        raise ValueError(f"the start must be an identifier of the scan: {fact!r}")

    def identifiers(self) -> list[InputClassification]:
        """The values that the scan searches, the most exact one first."""
        given = [(k, getattr(self, k)) for k in ("email", "phone", "name", "username")]
        given += [("org", org) for org in self.orgs]
        return [
            InputClassification.model_validate({"type": kind, "value": value})
            for kind, value in given
            if value
        ]

    @property
    def label(self) -> str:
        """The most exact identifier."""
        return self.identifiers()[0].value

    @property
    def known(self) -> KnownFacts:
        return KnownFacts(**self.model_dump(include=set(KnownFacts.model_fields)))

    @classmethod
    def of(cls, state: ScanState) -> ScanRequest:
        """The same scan again. The file of the person has what the user said."""
        given: dict[str, Any] = {c.type: c.value for c in state.classifications}
        given["orgs"] = [c.value for c in state.classifications if c.type == "org"]
        return cls(
            **{k: v for k, v in given.items() if k in cls.model_fields},
            city=state.location_city,
            state=state.location_state,
            zip_code=state.location_zip,
        )


def problems(error: ValidationError) -> str:
    """What is wrong with a request, one part for each field."""
    parts = []
    for e in error.errors(include_url=False):
        where = ".".join(str(x) for x in e["loc"])
        text = e["msg"].removeprefix("Value error, ")
        parts.append(f"{where}: {text}" if where else text)
    return "; ".join(parts)
