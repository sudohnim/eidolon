"""Who a person is: the user says it one time, in a form or in ``details.toml``."""

from __future__ import annotations

import json
import re
import tomllib
from collections.abc import Iterable
from contextlib import suppress
from datetime import date, datetime
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    ValidationError,
    model_validator,
)

from eidolon.core import repository
from eidolon.core.phones import e164
from eidolon.core.places import similar_states, state_code, zip_state
from eidolon.core.state import InputClassification, KnownFacts

_EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")
#: "Acme, Inc." is one company
_FIRM = {"inc", "llc", "ltd", "corp", "co"}
#: the page gives it, the user has it, or most people have none
_NOT_ASKED = ("page link", "account", "other names")


def is_email(value: str) -> bool:
    return bool(_EMAIL_RE.fullmatch(value))


def _words(value: str) -> str:
    """One space between words, and no signs that a name does not have."""
    return re.sub(r"[^\w\s\-']", "", " ".join(value.split()))


def clean_email(value: str) -> str:
    v = value.strip().lower()
    if not is_email(v):
        raise ValueError(f"invalid email address: {value!r}")
    return v


def clean_phone(value: str) -> str:
    if not (number := e164(value)):
        raise ValueError(
            f"not a valid phone number: {value!r}. A number outside the USA needs "
            "its country code, such as +44"
        )
    return number


def clean_name(value: str) -> str:
    if len(v := _words(value)) < 2:
        raise ValueError(f"name too short: {value!r}")
    return v


def clean_username(value: str) -> str:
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


def clean_text(value: str) -> str:
    """An employer, a school, a place, a company or a street."""
    v = " ".join(value.split())
    if not (2 <= len(v) <= 100 and v.isprintable()):
        raise ValueError(f"not a valid name: {value!r}")
    return v


def _birth_date(value: Any) -> str:
    """1980-02-28, or only the year"""
    text = f"{value}".strip()
    for form in ("%Y-%m-%d", "%m/%d/%Y", "%m-%d-%Y", "%B %d, %Y", "%b %d, %Y", "%Y"):
        with suppress(ValueError):
            day = datetime.strptime(text, form).date()
            if 1900 <= day.year and day <= date.today():
                return text if form == "%Y" else day.isoformat()
    raise ValueError(f"not a birth date: {text!r}. Write it as 1980-02-28")


def _items(value: Any) -> Any:
    """The parts of a text. Also between commas, "Reno, NV" stays one part."""
    if not isinstance(value, str):
        return value
    if re.search(r"[;\n]", value):
        return [x for x in map(str.strip, re.split(r"[;\n]", value)) if x]
    out: list[str] = []
    for part in filter(None, map(str.strip, value.split(","))):
        ends = state_code(part) or part.lower().rstrip(".") in _FIRM
        if out and ends and "," not in out[-1]:
            out[-1] += f", {part}"
        else:
            out.append(part)
    return out


Text = Annotated[str, AfterValidator(clean_text)]
Texts = Annotated[list[Text], BeforeValidator(_items)]


class Details(BaseModel):
    """Who a person is. An empty value is one that the user did not say."""

    model_config = ConfigDict(extra="forbid", coerce_numbers_to_str=True)

    name: Annotated[str, AfterValidator(clean_name)] = Field(
        default="",
        title="First and last name",
        description="Without the middle name.",
    )
    middle_name: Annotated[str, AfterValidator(_word)] = Field(
        default="",
        title="Middle name",
        description="Or its first letter. It tells this person from others with the "
        "same name.",
    )
    other_names: Texts = Field(
        default=[],
        title="Other names",
        description="For example an earlier last name.",
    )
    birth_date: Annotated[str, BeforeValidator(_birth_date)] = Field(
        default="",
        title="Birth date",
        description="For example 1980-02-28. The year alone helps to find the pages, "
        "but the forms need the full date.",
    )
    email: Annotated[str, AfterValidator(clean_email)] = Field(
        default="",
        title="Email address",
        description="The sites send their answers to it, so the person must be able "
        "to open this mailbox.",
    )
    reads_mail: Literal["No", "Yes"] = Field(
        default="No",
        title="Can your AI app use this mailbox?",
        description="Yes, if you connected it, for example Gmail. Then the app opens "
        "the links that the sites send, and sends the requests by email. It searches "
        "only for emails of these sites.",
    )
    letters: Literal["No", "Yes"] = Field(
        default="No",
        title="Write to companies that sell data too?",
        description="Yes sends one email from your mailbox to each of more than 500 "
        "companies, with your name and state. Some do not know you yet. Only for "
        "yourself. Eidolon asks again before the first one.",
    )
    phone: Annotated[str, AfterValidator(clean_phone)] = Field(
        default="",
        title="Phone number",
        description="For example (518) 555-0123.",
    )
    address: Text = Field(
        default="",
        title="House number and street",
        description="For example 12 Oak St. One wrong digit, and a site finds nobody.",
    )
    city: Annotated[str, AfterValidator(_word)] = Field(
        default="", title="City", description="Where the person lives now."
    )
    state: Annotated[str, AfterValidator(_state)] = Field(
        default="", title="State", description="For example NY or New York."
    )
    zip: Annotated[str, AfterValidator(_zip)] = Field(
        default="", title="ZIP code", description="For example 12207."
    )
    past_places: Texts = Field(
        default=[],
        title="Earlier cities",
        description="For example Reno, NV; Troy, NY. Many pages show an old city. "
        "No site gets them.",
    )
    relatives: Texts = Field(
        default=[],
        title="Two relatives",
        description="Their full names. The pages show them too. No site gets them.",
    )
    username: Annotated[str, AfterValidator(clean_username)] = Field(
        default="",
        title="Username",
        description="Only a scan for leaks needs it, without the @.",
    )
    employers: Texts = Field(
        default=[],
        title="Employers",
        description="Only a scan for leaks compares them. No site gets them.",
    )
    schools: Texts = Field(
        default=[],
        title="Schools",
        description="Only a scan for leaks compares them. No site gets them.",
    )
    helper_name: Annotated[str, AfterValidator(clean_name)] = Field(
        default="",
        title="Your own name, if this person agreed",
        description="You act for them, and some sites ask who sends the request.",
    )
    helper_email: Annotated[str, AfterValidator(clean_email)] = Field(
        default="",
        title="Your own email address, if this person agreed",
        description="Some sites send the answer to you too.",
    )

    @model_validator(mode="before")
    @classmethod
    def _drop_empty(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        return {k: v for k, v in data.items() if v or k not in cls.model_fields}

    def identifiers(self) -> list[InputClassification]:
        """The values that a scan searches, the most exact one first."""
        given = [(k, getattr(self, k)) for k in ("email", "phone", "name", "username")]
        return [
            InputClassification.model_validate({"type": kind, "value": value})
            for kind, value in given
            if value
        ]

    @property
    def known(self) -> KnownFacts:
        """What is only compared with the results."""
        return KnownFacts(**self.model_dump(include=set(KnownFacts.model_fields)))

    @property
    def age(self) -> str:
        """The age of today, or "" without the full birth date."""
        if len(self.birth_date) < 10:
            return ""
        born, now = date.fromisoformat(self.birth_date), date.today()
        before = (now.month, now.day) < (born.month, born.day)
        return f"{now.year - born.year - before}"

    def value(self, need: str) -> str:
        """What a form of a site gets for one of its ``needs``, or ""."""
        if need == "birth date" and not self.age:
            return ""
        value = getattr(self, need.replace(" ", "_"), "")
        return "; ".join(value) if isinstance(value, list) else value

    def lacks(self, needs: Iterable[str]) -> list[str]:
        """The needs of a form that the user did not say."""
        return [x for x in needs if x not in _NOT_ASKED and not self.value(x)]

    def check(self) -> None:
        """Raises ValueError if a scan or a search cannot start with this."""
        exact = self.email or self.phone or self.username
        if not exact and not self.name:
            raise ValueError("give an email, a phone, a name or a username")
        if not exact and not (self.city or self.state or self.zip):
            raise ValueError("a name alone also needs a city, a state or a zip code")

    @property
    def doubt(self) -> str:
        """Two values that do not agree. The user can know better."""
        there, here = zip_state(self.zip), state_code(self.state)
        if not there or not here or there == here:
            return ""
        return (
            f"{self.zip} is a ZIP code of {there.upper()}, and not of {self.state}. "
            "Correct it, or send it again if it is right"
        )


def field_of(need: str) -> str:
    """The detail behind a field of a form: an age comes from the birth date."""
    return "birth_date" if need == "age" else need.replace(" ", "_")


def valid(data: dict[str, Any]) -> Details:
    """The details without the values that are wrong."""
    try:
        return Details(**data)
    except ValidationError as exc:
        wrong = {e["loc"][0] for e in exc.errors()}
        return Details(**{k: v for k, v in data.items() if k not in wrong})


_HEAD = """\
# The details of one person. You can change them here: eidolon reads this file.
# Never write a password, an ID number or a card here.
"""


def read(path: Path) -> Details:
    """Its errors name no value: a tool can show them to a model."""
    if not path.exists():
        return Details()
    try:
        return Details.model_validate(tomllib.loads(path.read_text("utf-8-sig")))
    except ValidationError as exc:
        wrong = ", ".join(f"{e['loc'][0]}" for e in exc.errors())
        raise ValueError(f"correct {wrong} in the file {path}") from None
    except ValueError as exc:
        raise ValueError(f"correct the file {path}: {exc}") from None


def write(path: Path, details: Details) -> None:
    lines = [_HEAD]
    for name, field in Details.model_fields.items():
        value = json.dumps(getattr(details, name), ensure_ascii=False)
        lines.append(f"# {field.title}. {field.description}\n{name} = {value}\n")
    repository.write(path, "\n".join(lines))
