"""What a source searches for. More than one source can use the same input."""

from pydantic import BaseModel

from eidolon.core.names import name_words
from eidolon.core.places import state_code
from eidolon.sources.base import NotSearched


class EmailInput(BaseModel):
    email: str


class UsernameInput(BaseModel):
    username: str


class PhoneInput(BaseModel):
    phone: str


class NameInput(BaseModel):
    """A person, and the place where they live."""

    name: str
    city: str = ""
    state: str = ""
    zip_code: str = ""

    def need_full_name(self) -> None:
        if len(name_words(self.name)) < 2:
            raise NotSearched("it needs a first and a last name")

    @property
    def us_state(self) -> str:
        """The code of the state, for a source that has only records of the USA."""
        code = state_code(self.state)
        if self.state and not code:
            raise NotSearched(f"it has only records of the USA, not of {self.state}")
        return code


class DomainInput(BaseModel):
    domain: str


class CompanyInput(BaseModel):
    company: str


class IpInput(BaseModel):
    ip: str
