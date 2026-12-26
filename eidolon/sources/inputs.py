"""What a source searches for. More than one source can use the same input."""

from pydantic import BaseModel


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


class DomainInput(BaseModel):
    domain: str


class CompanyInput(BaseModel):
    company: str


class IpInput(BaseModel):
    ip: str
