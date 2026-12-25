"""Public registers that hold phone numbers: licenses, and complaints about calls.

Each entry in REGISTERS is one public Socrata dataset. No key is necessary.
"""

from __future__ import annotations

import re
from contextvars import copy_context
from dataclasses import dataclass

import httpx
import structlog
from pydantic import BaseModel

from eidolon.core.findings import Confidence, Finding, Severity
from eidolon.sources._http import client
from eidolon.sources.base import Tool
from eidolon.sources.libphonenumber import PhoneInput, normalize_phone
from eidolon.utils import daemon_future

PAGE = 100
COMPLAINTS = "https://opendata.fcc.gov/resource/3xyp-aqkj.json"
COMPLAINTS_LABEL = "FCC complaints about unwanted calls"


@dataclass(frozen=True)
class PhoneRegister:
    label: str
    url: str
    phone: str
    #: the columns with the name of a person
    person: tuple[str, ...] = ()
    business: str = ""
    #: the street columns, then the city, the state and the zip code
    place: tuple[str, ...] = ()
    date: str = ""
    #: the phone column holds a number and not a text
    numeric: bool = False


_NY = "https://data.ny.gov/resource/"
_NYC = "https://data.cityofnewyork.us/resource/"

REGISTERS = (
    PhoneRegister(
        "New York attorneys",
        _NY + "eqw2-r5nb.json",
        "phone_number",
        ("first_name", "last_name"),
        "company_name",
        ("street_1", "street_2", "city", "state", "zip"),
        "year_admitted",
    ),
    PhoneRegister(
        "New York contractors",
        _NY + "i4jv-zkey.json",
        "phone",
        (),
        "business_name",
        ("address", "city", "state", "zip_code"),
        "issued_date",
        numeric=True,
    ),
    PhoneRegister(
        "New York child care programs",
        _NY + "cb42-qumz.json",
        "phone_number",
        ("provider_name",),
        "facility_name",
        ("city", "state", "zip_code"),
        "license_issue_date",
    ),
    PhoneRegister(
        "New York City building permits",
        _NYC + "ipu4-2q9a.json",
        "permittee_s_phone__",
        ("permittee_s_first_name", "permittee_s_last_name"),
        "permittee_s_business_name",
        (),
        "issuance_date",
    ),
    PhoneRegister(
        "New York City building licenses",
        _NYC + "t8hj-ruu2.json",
        "business_phone_number",
        ("first_name", "last_name"),
        "business_name",
        (
            "business_house_number",
            "business_street_name",
            "license_business_city",
            "business_state",
            "business_zip_code",
        ),
    ),
    PhoneRegister(
        "New York City business licenses",
        _NYC + "w7w3-xahh.json",
        "contact_phone",
        (),
        "business_name",
        (
            "address_building",
            "address_street_name",
            "address_city",
            "address_state",
            "address_zip",
        ),
        "license_creation_date",
    ),
    PhoneRegister(
        "Missouri alcohol licenses",
        "https://data.mo.gov/resource/yyhn-562y.json",
        "phone_number",
        (),
        "licensee",
        ("street_number", "street", "city", "state", "zipcode"),
    ),
    PhoneRegister(
        "Washington State contractors",
        "https://data.wa.gov/resource/m8qx-ubtq.json",
        "phonenumber",
        ("primaryprincipalname",),
        "businessname",
        ("address1", "city", "state", "zip"),
        "licenseeffectivedate",
        numeric=True,
    ),
    PhoneRegister(
        "Seattle businesses",
        "https://cos-data.seattle.gov/resource/wnbq-64tb.json",
        "business_phone",
        (),
        "business_legal_name",
        ("street_address", "city", "state", "zip"),
        "license_start_date",
    ),
    PhoneRegister(
        "Orlando businesses",
        "https://data.cityoforlando.net/resource/7388-4re5.json",
        "phone",
        ("business_owner_name",),
        "business_name",
        ("business_address",),
        "business_open_date",
    ),
    PhoneRegister(
        "New Orleans businesses",
        "https://data.nola.gov/resource/hjcd-grvu.json",
        "phonenumber",
        ("ownername",),
        "businessname",
        ("address", "city", "state", "zip"),
        "businessstartdate",
    ),
)


_COMPANY = re.compile(
    r"\b(l\.?l\.?c|inc|corp|co|ltd|l\.?l?\.?p|pllc|pc|company|group|services?|trust|"
    r"partners|associates|enterprises|holdings|restaurant|church|center|school|"
    r"day ?care|child ?care|construction|management|city|state|university)\b",
    re.I,
)


class PhoneEntry(BaseModel):
    register_name: str
    person: str = ""
    business: str = ""
    address: str = ""
    year: str = ""


class PhoneRegistersOutput(BaseModel):
    entries: list[PhoneEntry] = []
    complaints: int = 0
    last_complaint: str = ""


def _human(name: str) -> str:
    """The name as "First Last", or nothing for the name of a company."""
    if _COMPANY.search(name) or re.search(r"\d|&", name):
        return ""
    last, comma, first = name.partition(",")
    words = (f"{first} {last}" if comma else name).split()
    return " ".join(words).title() if 2 <= len(words) <= 4 else ""


def _formats(phone: str) -> str:
    """The forms of a US number in the registers, as a list for the query."""
    area, office, line = phone[-10:-7], phone[-7:-4], phone[-4:]
    forms = (
        f"{area}{office}{line}",
        f"{area}-{office}-{line}",
        f"({area}) {office}-{line}",
        f"({area}){office}-{line}",
    )
    return ",".join(f"'{form}'" for form in forms)


def _get(url: str, params: dict[str, str | int]) -> list[dict]:
    # a query on a cold dataset takes up to 30 seconds
    with client(timeout=httpx.Timeout(10.0, read=45.0)) as http:
        resp = http.get(url, params=params)
    resp.raise_for_status()
    return resp.json()


def _read(reg: PhoneRegister, phone: str) -> list[PhoneEntry]:
    forms = phone[-10:] if reg.numeric else _formats(phone)
    where = f"{reg.phone} in({forms})"
    entries: dict[tuple[str, str, str], PhoneEntry] = {}
    for row in _get(reg.url, {"$where": where, "$limit": PAGE}):
        text = {k: re.sub(r"\s+", " ", str(v)).strip() for k, v in row.items()}
        *street, city, state, zip_code = [
            *("" for _ in range(3 - len(reg.place))),
            *(text.get(c, "") for c in reg.place),
        ]
        parts = (" ".join(filter(None, street)), city, f"{state} {zip_code[:5]}")
        dated = re.search(r"(19|20)\d\d", text.get(reg.date, ""))
        entry = PhoneEntry(
            register_name=reg.label,
            person=" ".join(text[c] for c in reg.person if text.get(c)),
            business=text.get(reg.business, ""),
            address=", ".join(p.strip() for p in parts if p.strip()),
            year=dated[0] if dated else "",
        )
        key = (entry.person.lower(), entry.business.lower(), entry.address.lower())
        if key not in entries or entry.year > entries[key].year:
            entries[key] = entry
    return list(entries.values())


def _complaints(phone: str) -> tuple[int, str]:
    forms = _formats(phone)
    select = "count(*) as total,max(issue_date) as last"
    # the caller often gives a number that is not theirs
    where = f"caller_id_number in({forms})"
    row = _get(COMPLAINTS, {"$select": select, "$where": where})[0]
    return int(row["total"]), str(row.get("last") or "")[:4]


class PhoneRegisters(Tool[PhoneInput, PhoneRegistersOutput]):
    name = "phone_registers"
    input_type = "phone"
    input_schema = PhoneInput
    output_schema = PhoneRegistersOutput
    timeout_s = 45
    #: one open-data host per state or city
    vendor = ""

    def _input_value(self, inp: PhoneInput) -> str:
        return inp.phone

    def to_findings(self, out: PhoneRegistersOutput) -> list[Finding]:
        findings = [
            Finding(
                kind="phone_record",
                dedup_key=(
                    f"phone_record:{e.register_name}:{e.person}:{e.business}:"
                    f"{e.address}"
                ).lower(),
                title=e.person or e.business,
                severity=Severity.MEDIUM,
                # a number goes to another person after some years
                confidence=Confidence.POSSIBLE,
                payload=e.model_dump(),
            )
            for e in out.entries
        ]
        # the number of an office has many names, and none is the target for sure
        names = {name for e in out.entries if (name := _human(e.person))}
        findings += [
            Finding(
                kind="footprint_element",
                dedup_key=f"phone_name:{name}".lower(),
                title=name,
                severity=Severity.INFO,
                confidence=Confidence.POSSIBLE,
                payload={"element_type": "HUMAN_NAME", "value": name},
            )
            for name in names
            if len(names) == 1
        ]
        if out.complaints:
            findings.append(
                Finding(
                    kind="phone_complaints",
                    dedup_key="phone_complaints",
                    title=f"{out.complaints} complaints about calls from this number",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    payload={"count": out.complaints, "last": out.last_complaint},
                )
            )
        return findings

    def run_summary(self, out: PhoneRegistersOutput) -> str:
        return (
            f"{len(out.entries)} entries, {out.complaints} complaints about calls "
            "from this number"
        )

    def _run(
        self, inp: PhoneInput, log: structlog.stdlib.BoundLogger
    ) -> PhoneRegistersOutput:
        phone = normalize_phone(inp.phone)
        if not re.fullmatch(r"\+1\d{10}", phone):
            self.incomplete = "the registers hold US numbers only"
            return PhoneRegistersOutput()
        futures = [
            (r.label, daemon_future(copy_context().run, _read, r, phone))
            for r in REGISTERS
        ]
        calls = daemon_future(copy_context().run, _complaints, phone)
        self._settle([calls, *(f for _, f in futures)])
        out, failed = PhoneRegistersOutput(), []
        for label, future in futures:
            try:
                out.entries += future.result(timeout=0)
            except Exception as e:
                log.warning("register failed", register=label, error=type(e).__name__)
                failed.append(label)
        try:
            out.complaints, out.last_complaint = calls.result(timeout=0)
        except Exception as e:
            log.warning("complaints failed", error=type(e).__name__)
            failed.append(COMPLAINTS_LABEL)
        if len(failed) > len(REGISTERS):
            raise RuntimeError("no register answered")
        if failed:
            self.incomplete = "no answer from " + ", ".join(failed)
        log.info("ok", entries=len(out.entries))
        return out
