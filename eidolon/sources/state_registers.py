"""Open registers of states and cities: donors, owners and license holders.

``data/registers.json`` has the columns of each register and who holds it. The
register of health providers covers all states. No key is necessary.
"""

from __future__ import annotations

import re
import string
from collections.abc import Sequence
from contextvars import copy_context
from dataclasses import dataclass, replace
from datetime import date

import httpx
import structlog
from pydantic import BaseModel

from eidolon.core.findings import Confidence, Finding, PersonRecord, Severity
from eidolon.core.names import NO_MIDDLE, fold, given_names, name_words, other_middle
from eidolon.core.places import BOROUGH_ZIPS, borough, in_area
from eidolon.sources._http import client
from eidolon.sources.base import NotSearched, Tool
from eidolon.sources.inputs import NameInput
from eidolon.utils import daemon_future, load_data

PAGE = 200
#: one name with more employers than this belongs to many people
MAX_EMPLOYERS = 5
PROVIDER_PAGE = "https://npiregistry.cms.hhs.gov/provider-view"
PROVIDERS = "https://npiregistry.cms.hhs.gov/api/"
PROVIDERS_LABEL = "US health provider register"


@dataclass(frozen=True)
class Register:
    label: str
    url: str
    #: one column with the full name, or the first and the last name
    names: Sequence[str]
    #: the street columns, then the city, the state and the zip code
    place: Sequence[str] = ()
    #: empty when the register gives no date
    date: str = ""
    #: the job, then the employer
    job: Sequence[str] = ()
    #: the job of each person in a register of one profession
    role: str = ""
    last_first: bool = True
    #: a register too large to search in full
    recent_only: bool = False
    #: the cities of an employer, in a register without addresses
    works_in: Sequence[str] = ()
    #: the last place column holds the city, the state and the zip code
    one_line: bool = False
    #: a layer of a map server, not a Socrata dataset
    arcgis: bool = False
    #: the column of the second owner
    second: str = ""
    #: the part of the area that the register does not cover
    gap: str = ""
    #: false when the search for the second name of a couple is too slow
    couples: bool = True


def _registers() -> dict[str, list[Register]]:
    """The registers of each state that a name search can read."""
    found: dict[str, list[Register]] = {}
    for entry in load_data("registers.json")["registers"]:
        for form in entry.get("by_name", []):
            register = Register(entry["label"], entry["url"], **form)
            found.setdefault(entry["area"], []).append(register)
    return found


REGISTERS = _registers()


class RegisterEntry(BaseModel):
    """The entries of one register with one address."""

    register_name: str
    person: str
    address: str = ""
    jobs: list[str] = []
    first_year: str = ""
    last_year: str = ""
    url: str = ""
    same_area: bool = False


class StateRegistersOutput(BaseModel):
    entries: list[RegisterEntry] = []


def _forms(reg: Register) -> list[Register]:
    """The register once per column and order of the name."""
    if not reg.arcgis:
        return [reg]
    # the owner is "SMITH JOHN" in one county and "John Smith" in the next one
    return [
        replace(reg, names=(column,), last_first=order)
        for column in filter(None, (*reg.names, reg.second))
        for order in (True, False)
    ]


def _where(reg: Register, first: str, last: str) -> str:
    last = last.upper().replace("'", "''")
    column = f"upper({reg.names[0]})"
    tests = []
    for n, name in enumerate(given_names(first)):
        form = name.upper().replace("'", "''")
        if not reg.last_first:
            # "MARY DOE TRUST" or spaces after the name; too slow on the shared host
            ends = ("",) if ".arcgis.com/" in reg.url else ("", " %")
            tests += [f"{column} like '{form} %{last}{end}'" for end in ends]
            continue
        two = len(reg.names) == 2
        for sep in ("",) if two else (" ", "  ", ",", ", "):
            start = form if two else f"{last}{sep}{form}"
            # "ED%" would fill the page with EDNA and EDUARDO
            tests += (
                [f"{column} like '{start}%'"]
                if n == 0
                else [f"{column} = '{start}'", f"{column} like '{start} %'"]
            )
    owners = reg.role == "Property owner" and len(reg.names) == 1
    if owners and reg.couples and reg.last_first:
        # a couple: "SMITH JOHN & MARY", "SMITH JOHN AND SMITH MARY"
        form = first.upper().replace("'", "''")
        tests += [
            f"{column} like '{last}%{link}{name}%'"
            for link in ("& ", " AND ")
            for name in (form, f"{last} {form}")
        ]
    where = " OR ".join(tests)
    if len(reg.names) == 2:
        return f"({where}) AND upper({reg.names[1]}) = '{last}'"
    return where


def _is_person(reg: Register, listed: str, first: str, last: str) -> bool:
    words, family = name_words(listed), name_words(last)
    if reg.role == "Property owner" and reg.last_first and len(reg.names) == 1:
        _, *others = re.split(r"&|\band\b", listed, flags=re.I)
        if others and words[: len(family)] == family:
            for other in map(name_words, others):
                own = other[len(family) :] if other[: len(family)] == family else other
                if any(own[: len(g)] == g for g in map(name_words, given_names(first))):
                    return True
    for given in map(name_words, given_names(first)):
        if len(reg.names) == 2 or not reg.last_first:
            parts = [
                [w for w in name_words(part) if w not in NO_MIDDLE]
                for part in re.split(r"&|\band\b", listed, flags=re.I)
            ]
            for own in parts:
                # "JANE A & NEIL DOE": the first owner has no last name
                rest = own[len(given) :]
                if all(len(w) == 1 for w in rest):
                    own = own + parts[-1][-len(family) :]
                if own[: len(given)] == given and own[-len(family) :] == family:
                    return True
        elif words[: len(family) + len(given)] == family + given:
            return True
    return False


def _split_place(place: list[str]) -> list[str]:
    """The street, city, state and zip code: "1 Elm St, Reno, NV 89501-1234"."""
    text = ", ".join(" ".join(p.split()) for p in "\n".join(place).splitlines() if p)
    found = re.search(r"^(?:(.*), )?([^,]+),? ([A-Z]{2}) (\d{5})[-\d]*(?: US)?$", text)
    return [part or "" for part in found.groups()] if found else [text, "", "", ""]


def _job(text: str) -> str:
    # a short code is a license type, such as "RN"
    if len(text) <= 3:
        return text
    return string.capwords(re.sub(r"(?<=[a-z])(?=[A-Z])", " ", text))


def _arcgis_query(reg: Register, inp: NameInput, where: str) -> dict:
    """The query for a map server, only for the area that the user gave."""
    city, zip_code = (reg.place[-1], "") if reg.one_line else reg.place[-3::2]
    near = []
    if inp.city:
        name = inp.city.upper().replace("'", "''")
        near.append(f"upper({city}) LIKE '{name}%'")
    if zip_code:
        # a home in Queens has the city "Flushing" or "Jamaica"
        zips = BOROUGH_ZIPS.get(borough(inp.city), ())
        near += [f"{zip_code} LIKE '{z}%'" for z in (inp.zip_code[:5], *zips) if z]
    where = f"({where})" + (f" AND ({' OR '.join(near)})" if near else "")
    if ".arcgis.com/" in reg.url:
        # this host ignores the case, and upper() makes it read each row
        where = re.sub(r"upper\((\w+)\)", r"\1", where)
    return {
        "where": where,
        "outFields": ",".join(
            filter(None, (*reg.names, reg.second, *reg.place, reg.date))
        ),
        "returnGeometry": "false",
        "resultRecordCount": PAGE,
        "f": "json",
    }


def _read(reg: Register, inp: NameInput) -> tuple[list[RegisterEntry], bool]:
    """The entries, and whether the register has more than one page of them."""
    first, *_, last = fold(inp.name).split()
    forms = _forms(reg)
    where = " OR ".join(_where(form, first, last) for form in forms)
    params: dict[str, str | int] = {
        "$where": where,
        "$limit": PAGE,
    }
    if reg.recent_only:
        this = date.today().year
        params["$where"] = (
            f"{reg.date} in('{this}','{this - 1}') AND ({params['$where']})"
        )
    if reg.date:
        params["$order"] = f"{reg.date} DESC"
    url = reg.url
    if reg.arcgis:
        url, params = f"{url}/query", _arcgis_query(reg, inp, where)
    # a query on a cold dataset takes up to 30 seconds
    with client(timeout=httpx.Timeout(10.0, read=60.0)) as http:
        resp = http.get(url, params=params)
    resp.raise_for_status()
    rows = resp.json()
    if reg.arcgis:
        # an error has the status 200 and no "features"
        rows = [
            {k: str(v).strip() for k, v in f["attributes"].items() if v is not None}
            for f in rows["features"]
        ]
    entries: dict[str, RegisterEntry] = {}
    for row in rows:
        for form in forms:
            person = " ".join(row.get(n) or "" for n in form.names).strip()
            if _is_person(form, person, first, last):
                break
        else:
            continue
        place = [row.get(c) or "" for c in reg.place] if reg.place else [""] * 3
        if reg.one_line:
            place = _split_place(place)
        *street, city, state, zip_code = place
        # some registers hold a zip code as a number: "6001.0"
        zip_code = zip_code.removesuffix(".0").zfill(5)[:5] if zip_code else ""
        # and a city as "AVON  CT"
        city = re.sub(rf"\s+{state or inp.us_state}$", "", city, flags=re.I)
        parts = (" ".join(filter(None, street)), city, f"{state} {zip_code}".strip())
        address = ", ".join(filter(None, parts))
        dated = re.search(r"(19|20)\d\d", row.get(reg.date) or "")
        year = dated[0] if dated else ""
        employer = (row.get(reg.job[-1]) or "") if reg.job else ""
        entry = entries.setdefault(
            " ".join(name_words(address if reg.place else employer)),
            RegisterEntry(
                register_name=reg.label,
                person=person,
                address=address,
                last_year=year,
                url=str(resp.request.url),
            ),
        )
        years = [y for y in (entry.first_year, entry.last_year, year) if y]
        entry.first_year, entry.last_year = (
            (min(years), max(years)) if years else ("", "")
        )
        entry.same_area = in_area(city, zip_code, inp.city, inp.zip_code) or any(
            in_area(c, "", inp.city) for c in reg.works_in
        )
        job = " at ".join(filter(None, (_job(row.get(c) or "") for c in reg.job)))
        if (job := job or reg.role) and job not in entry.jobs:
            entry.jobs.append(job)
    if not reg.place and len(entries) > MAX_EMPLOYERS:
        for entry in entries.values():
            entry.same_area = False
    return list(entries.values()), len(rows) == PAGE


def _providers(inp: NameInput) -> tuple[list[RegisterEntry], bool]:
    """Health providers of the state; the mailing address is often a home."""
    first, *_, last = fold(inp.name).split()
    params: dict[str, str | int] = {
        "version": "2.1",
        "enumeration_type": "NPI-1",
        "first_name": first,
        "last_name": last,
        "state": inp.us_state.upper(),
        "limit": PAGE,
    }
    with client() as http:
        resp = http.get(PROVIDERS, params=params)
    resp.raise_for_status()
    rows = resp.json().get("results", [])
    entries: dict[str, RegisterEntry] = {}
    for row in rows:
        basic = row["basic"]
        jobs = [t["desc"] for t in row["taxonomies"] if t.get("primary") and t["desc"]]
        for a in row["addresses"]:
            city, zip_code = a["city"], a["postal_code"][:5]
            street = f"{a['address_1']} {a.get('address_2', '')}".strip()
            address = f"{street}, {city}, {a['state']} {zip_code}"
            entries[f"{row['number']}{address}"] = RegisterEntry(
                register_name=PROVIDERS_LABEL,
                person=f"{basic['first_name']} {basic['last_name']}",
                address=address,
                jobs=jobs,
                first_year=basic["enumeration_date"][:4],
                last_year=basic["last_updated"][:4],
                url=f"{PROVIDER_PAGE}/{row['number']}",
                same_area=in_area(city, zip_code, inp.city, inp.zip_code),
            )
    return list(entries.values()), len(rows) == PAGE


class StateRegisters(Tool[NameInput, StateRegistersOutput]):
    name = "state_registers"
    output_schema = StateRegistersOutput
    #: one open-data host per state or city
    vendor = ""
    timeout_s = 45

    def check(self, inp: NameInput) -> None:
        inp.need_full_name()
        if not inp.us_state:
            raise NotSearched("it needs a state")

    def to_findings(self, out: StateRegistersOutput) -> list[Finding]:
        return [
            PersonRecord(
                # a namesake can live in the same city
                confidence=(
                    Confidence.POSSIBLE if e.same_area else Confidence.UNVERIFIED
                ),
                severity=(
                    Severity.INFO
                    if not e.same_area
                    else Severity.MEDIUM if e.address else Severity.LOW
                ),
                dedup_key=f"register:{e.register_name}:{e.person}:"
                f"{e.address or (e.jobs or [""])[0].rpartition(" at ")[2]}".lower(),
                title=f"{e.register_name}: {e.address or e.person}",
                register_name=e.register_name,
                person=e.person,
                address=e.address,
                jobs=e.jobs,
                years="-".join(dict.fromkeys([e.first_year, e.last_year])),
                url=e.url,
            )
            for e in out.entries
        ]

    def run_summary(self, out: StateRegistersOutput) -> str:
        near = sum(e.same_area for e in out.entries)
        return f"{near} entries in the same area, {len(out.entries) - near} for others"

    def _run(
        self, inp: NameInput, log: structlog.stdlib.BoundLogger
    ) -> StateRegistersOutput:
        registers = REGISTERS.get(inp.us_state, [])
        futures = [
            (r.label, daemon_future(copy_context().run, _read, r, inp))
            for r in registers
        ]
        futures.append(
            (PROVIDERS_LABEL, daemon_future(copy_context().run, _providers, inp))
        )
        self._settle(f for _, f in futures)
        entries: list[RegisterEntry] = []
        notes = []
        for label, future in futures:
            try:
                found, more = future.result(timeout=0)
            except Exception as e:
                log.warning("register failed", register=label, error=type(e).__name__)
                notes.append(f"{label} failed")
                continue
            entries += found
            if more:
                notes.append(f"{label}: read the newest {PAGE} entries")
        if len([n for n in notes if n.endswith("failed")]) == len(futures):
            raise RuntimeError("no register answered")
        notes += [f"{r.label}: {r.gap}" for r in registers if r.gap]
        if not registers:
            notes.append("no open register for this state, only the national one")
        self.incomplete = "; ".join(dict.fromkeys(notes))
        for entry in entries:
            entry.same_area &= not other_middle(inp.name, entry.person)
        entries.sort(key=lambda e: not e.same_area)
        log.info("ok", entries=len(entries))
        return StateRegistersOutput(entries=entries)
