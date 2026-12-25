"""Open registers of states and cities: donors, owners and license holders.

Each entry in REGISTERS is one public Socrata dataset. The register of health
providers covers all states. No key is necessary.
"""

from __future__ import annotations

import re
import string
from contextvars import copy_context
from dataclasses import dataclass, replace
from datetime import date

import httpx
import structlog
from pydantic import BaseModel

from eidolon.core.findings import Confidence, Finding, PersonRecord, Severity
from eidolon.sources._http import client
from eidolon.sources.base import Tool
from eidolon.sources.broker_scan import state_to_abbrev
from eidolon.sources.ny_corporations import NO_MIDDLE, _words, other_middle
from eidolon.sources.places import BOROUGH_ZIPS, BOROUGHS, in_area
from eidolon.utils import daemon_future, fold, given_names

PAGE = 200
#: one name with more employers than this belongs to many people
MAX_EMPLOYERS = 5
PROVIDERS = "https://npiregistry.cms.hhs.gov/api/"
PROVIDERS_LABEL = "US health provider register"


@dataclass(frozen=True)
class Register:
    label: str
    url: str
    #: one column with the full name, or the first and the last name
    names: tuple[str, ...]
    #: the street columns, then the city, the state and the zip code
    place: tuple[str, ...]
    #: empty when the register gives no date
    date: str
    #: the job, then the employer
    job: tuple[str, ...] = ()
    #: the job of each person in a register of one profession
    role: str = ""
    last_first: bool = True
    #: a register too large to search in full
    recent_only: bool = False
    #: the cities of an employer, in a register without addresses
    works_in: tuple[str, ...] = ()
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


_NY = "https://data.ny.gov/resource/"
_NYC = "https://data.cityofnewyork.us/resource/"
_WA = "https://data.wa.gov/resource/"
_NEW_YORK = tuple(BOROUGHS)

REGISTERS: dict[str, list[Register]] = {
    "ny": [
        Register(
            "New York State campaign donations",
            _NY + "e9ss-239a.json",
            ("flng_ent_first_name", "flng_ent_last_name"),
            ("flng_ent_add1", "flng_ent_city", "flng_ent_state", "flng_ent_zip"),
            "sched_date",
            ("emp_occupation", "employer"),
        ),
        Register(
            "New York City campaign donations",
            _NYC + "rjkp-yttg.json",
            ("name",),
            ("strno", "strname", "city", "state", "zip"),
            "date",
            ("occupation", "empname"),
        ),
        Register(
            "New York City property deeds and mortgages",
            _NYC + "636b-3b5g.json",
            ("name",),
            ("address_1", "address_2", "city", "state", "zip"),
            "good_through_date",
        ),
        Register(
            "New York property tax rolls",
            _NY + "7vem-aaz7.json",
            ("primary_owner_first_name", "primary_owner_last_name"),
            (
                "mailing_address_number",
                "mailing_address_street",
                "mailing_address_suff",
                "mailing_address_city",
                "mailing_address_state",
                "mailing_address_zip",
            ),
            "roll_year",
            role="Property owner",
        ),
        Register(
            "New York attorneys",
            _NY + "eqw2-r5nb.json",
            ("first_name", "last_name"),
            ("street_1", "street_2", "city", "state", "zip"),
            "year_admitted",
            ("company_name",),
            role="Attorney",
        ),
        Register(
            "New York notaries",
            _NY + "rwbv-mz6z.json",
            ("commission_holder_name",),
            (
                "business_address_1_if_available",
                "business_city_if_available",
                "business_state_if_available",
                "business_zip_if_available",
            ),
            "term_issue_date",
            role="Notary",
            last_first=False,
        ),
        Register(
            "New York real estate licenses",
            _NY + "yg7h-zjbf.json",
            ("license_holder_name",),
            (
                "business_address_1",
                "business_city",
                "business_state",
                "business_zip",
            ),
            "license_expiration_date",
            ("license_type", "business_name"),
        ),
        Register(
            "New York City building permits",
            _NYC + "ipu4-2q9a.json",
            ("owner_s_first_name", "owner_s_last_name"),
            (
                "owner_s_house__",
                "owner_s_house_street_name",
                "city",
                "state",
                "owner_s_zip_code",
            ),
            "issuance_date",
            role="Owner on a building permit",
        ),
        # most permits have only the address of the building
        Register(
            "New York City building permits",
            _NYC + "ipu4-2q9a.json",
            ("owner_s_first_name", "owner_s_last_name"),
            ("house__", "street_name", "borough", "", "zip_code"),
            "issuance_date",
            role="Owner of this building on a permit",
        ),
        Register(
            "New York City property lots",
            _NYC + "64uk-42ks.json",
            ("ownername",),
            ("address", "", "borough", "zipcode"),
            "",
            role="Property owner",
        ),
        Register(
            "New York City property lots",
            _NYC + "64uk-42ks.json",
            ("ownername",),
            ("address", "", "borough", "zipcode"),
            "",
            role="Property owner",
            last_first=False,
        ),
        Register(
            "New York City building code tickets",
            _NYC + "6bgk-3dad.json",
            ("respondent_name",),
            (
                "respondent_house_number",
                "respondent_street",
                "respondent_city",
                "",
                "respondent_zip",
            ),
            "issue_date",
            role="Got a building code ticket",
        ),
        Register(
            "New York City landlords",
            _NYC + "feu5-w2e2.json",
            ("firstname", "lastname"),
            (
                "businesshousenumber",
                "businessstreetname",
                "businessapartment",
                "businesscity",
                "businessstate",
                "businesszip",
            ),
            "",
            ("type", "corporationname"),
        ),
        Register(
            "New York City civil service lists",
            _NYC + "vx8i-nprf.json",
            ("first_name", "last_name"),
            (),
            "established_date",
            ("list_title_desc",),
            works_in=_NEW_YORK,
        ),
        Register(
            "New York tax preparers",
            _NY + "b7jj-bh4g.json",
            ("first_name", "last_name"),
            ("city", "state", "zip"),
            "",
            role="Tax preparer",
        ),
        Register(
            "New York City payroll",
            _NYC + "k397-673e.json",
            ("first_name", "last_name"),
            (),
            "fiscal_year",
            ("title_description", "agency_name"),
            works_in=_NEW_YORK,
        ),
        Register(
            "New York transit payroll",
            _NY + "kcjb-nf3e.json",
            ("name",),
            (),
            "balance_year",
            ("working_title", "working_agency"),
            works_in=_NEW_YORK,
        ),
        Register(
            "New York state authority payroll",
            _NY + "unag-2p27.json",
            ("first_name", "last_name"),
            (),
            "fiscal_year_end_date",
            ("title", "authority_name"),
        ),
        Register(
            "New York local authority payroll",
            _NY + "fx93-cifz.json",
            ("first_name", "last_name"),
            (),
            "fiscal_year_end_date",
            ("title", "authority_name"),
        ),
    ],
    "ca": [
        Register(
            "Los Angeles campaign donations",
            "https://data.lacity.org/resource/m6g2-gc6c.json",
            ("con_name",),
            (
                "con_city_nm",
                "con_state_nm",
                "con_zip_cd",
            ),
            "con_date",
            last_first=False,
        ),
        Register(
            "Los Angeles payroll",
            "https://controllerdata.lacity.org/resource/g9h8-fvhu.json",
            ("first_name", "last_name"),
            (),
            "pay_year",
            ("job_title", "fms_department_title"),
            works_in=("los angeles",),
        ),
    ],
    "co": [
        Register(
            "Denver property owners",
            "https://data.colorado.gov/resource/tsdg-z9uy.json",
            ("owner_name",),
            (
                "owner_address_line1",
                "owner_address_line2",
                "owner_city",
                "owner_state",
                "owner_zip",
            ),
            "sale_year",
            role="Property owner",
        ),
        Register(
            "Colorado professional licenses",
            "https://data.colorado.gov/resource/7s5z-vewr.json",
            (
                "firstname",
                "lastname",
            ),
            (
                "city",
                "state",
                "mailzipcode",
            ),
            "licenselastreneweddate",
            ("licensetype",),
        ),
    ],
    "ct": [
        Register(
            "Connecticut property owners",
            "https://data.ct.gov/resource/ibe8-9i3q.json",
            ("owner",),
            (
                "mailing_address",
                "mailing_address_2",
                "mailing_city",
                "mailing_state",
                "mailing_zip",
            ),
            "",
            role="Property owner",
        ),
    ],
    "de": [
        Register(
            "Delaware well permits",
            "https://data.delaware.gov/resource/2655-qn8j.json",
            ("owner",),
            ("owneraddressfull",),
            "permitapprovaldate",
            role="Owner on a well permit",
            one_line=True,
        ),
        Register(
            "Delaware notaries",
            "https://data.delaware.gov/resource/q8dr-mj6p.json",
            ("full_name",),
            (
                "city",
                "",
                "",
            ),
            "",
            role="Notary",
            last_first=False,
        ),
        Register(
            "Delaware professional licenses",
            "https://data.delaware.gov/resource/pjnv-eaih.json",
            (
                "first_name",
                "last_name",
            ),
            (
                "city",
                "state",
                "zip_code",
            ),
            "issue_date",
            ("license_type",),
        ),
    ],
    "hi": [
        Register(
            "Hawaii campaign donations",
            "https://hicscdata.hawaii.gov/resource/jexd-xbcg.json",
            ("contributor_name",),
            (
                "street_address_1",
                "street_address_2",
                "city",
                "state",
                "zip_code",
            ),
            "date",
            (
                "occupation",
                "employer",
            ),
        ),
    ],
    "il": [
        Register(
            "Chicago business owners",
            "https://data.cityofchicago.org/resource/ezma-pppn.json",
            (
                "owner_first_name",
                "owner_last_name",
            ),
            (),
            "",
            job=(
                "owner_title",
                "doing_business_as_name",
            ),
            works_in=("chicago",),
        ),
        Register(
            "Cook County property owners",
            "https://datacatalog.cookcountyil.gov/resource/3723-97qp.json",
            ("owner_address_name",),
            (
                "owner_address_full",
                "owner_address_city_name",
                "owner_address_state",
                "owner_address_zipcode_1",
            ),
            "year",
            role="Property owner",
            last_first=False,
            recent_only=True,
        ),
        Register(
            "Illinois professional licenses",
            "https://illinois-edp.data.socrata.com/resource/pzzh-kp68.json",
            (
                "first_name",
                "last_name",
            ),
            (
                "city",
                "state",
                "zip",
            ),
            "effective_date",
            ("description",),
        ),
        Register(
            "Cook County payroll",
            "https://datacatalog.cookcountyil.gov/resource/xu6t-uvny.json",
            ("first_name", "last_name"),
            (),
            "fiscal_year",
            ("job_title", "office_name"),
            works_in=("chicago",),
        ),
        Register(
            "Chicago payroll",
            "https://data.cityofchicago.org/resource/xzkq-xp2w.json",
            ("name",),
            (),
            "",
            ("job_titles", "department"),
            works_in=("chicago",),
        ),
    ],
    "la": [
        Register(
            "Baton Rouge property owners",
            "https://data.brla.gov/resource/ei2c-krsr.json",
            ("owner",),
            (
                "owner_address",
                "owner_city_state_zip",
            ),
            "sale_year",
            role="Property owner",
            one_line=True,
        ),
        Register(
            "New Orleans business owners",
            "https://data.nola.gov/resource/hjcd-grvu.json",
            ("ownername",),
            (
                "mailaddress",
                "mailcity",
                "mailstate",
                "mailzip",
            ),
            "businessstartdate",
            job=("businessname",),
            last_first=False,
        ),
        Register(
            "Baton Rouge payroll",
            "https://data.brla.gov/resource/g9vh-zeiw.json",
            ("first_name", "last_name"),
            (),
            "year",
            ("job_title", "department_name"),
            works_in=("baton rouge",),
        ),
    ],
    "nj": [
        Register(
            "New Jersey state payroll",
            "https://data.nj.gov/resource/iqwc-r2w7.json",
            (
                "first_name",
                "last_name",
            ),
            (),
            "calendar_year",
            job=(
                "master_title_desc",
                "master_department_agency_desc",
            ),
        ),
        Register(
            "New Jersey public pension members",
            "https://data.nj.gov/resource/44xg-bswk.json",
            ("member_first_name", "member_last_name"),
            (),
            "as_of_date",
            ("employer_name",),
        ),
    ],
    "oh": [
        Register(
            "Cincinnati payroll",
            "https://data.cincinnati-oh.gov/resource/wmj4-ygbf.json",
            ("name",),
            (),
            "job_entry_dt",
            ("business_title", "deptname"),
            works_in=("cincinnati",),
        ),
    ],
    "vt": [
        Register(
            "Vermont state payroll",
            "https://data.vermont.gov/resource/jgqy-2smf.json",
            ("name",),
            (),
            "data_as_of",
            ("job_title", "department"),
        ),
    ],
    "or": [
        Register(
            "Oregon building licenses",
            "https://data.oregon.gov/resource/vhbr-cuaq.json",
            ("full_name",),
            (
                "addr1",
                "addr2",
                "city",
                "state",
                "zipcode",
            ),
            "",
            ("lictype",),
            last_first=False,
        ),
    ],
    "tx": [
        Register(
            "Texas notaries",
            "https://data.texas.gov/resource/gmd3-bnrd.json",
            (
                "first_name",
                "last_name",
            ),
            ("address",),
            "effective_date",
            role="Notary",
            one_line=True,
        ),
        Register(
            "Collin County property owners",
            "https://data.texas.gov/resource/vffy-snc6.json",
            ("ownername",),
            (
                "owneraddrline1",
                "owneraddrline2",
                "owneraddrcity",
                "owneraddrstate",
                "owneraddrzip",
            ),
            "deedeffdate",
            role="Property owner",
        ),
        Register(
            "Williamson County property owners",
            "https://data.wcad.org/resource/bbia-wsxs.json",
            (
                "namefirst",
                "namelast",
            ),
            (
                "address1",
                "address2",
                "city",
                "state",
                "zip",
            ),
            "dateaddrchanged",
            role="Property owner",
        ),
    ],
    "ma": [
        Register(
            "Cambridge property owners",
            "https://data.cambridgema.gov/resource/eey2-rv59.json",
            ("owner_name",),
            (
                "owner_address",
                "owner_city",
                "owner_state",
                "owner_zip",
            ),
            "yearofassessment",
            role="Property owner",
        ),
    ],
    "ri": [
        Register(
            "Providence property owners",
            "https://data.providenceri.gov/resource/xvti-7dtw.json",
            (
                "first_name",
                "last_name",
            ),
            (
                "formated_address",
                "city",
                "state",
                "zip_postal",
            ),
            "",
            role="Property owner",
        ),
    ],
    "va": [
        Register(
            "Norfolk property owners",
            "https://data.norfolk.gov/resource/yvpm-8aid.json",
            ("owner",),
            (
                "property_street_number",
                "property_street_name",
                "property_street_type",
                "property_city",
                "",
                "property_zip",
            ),
            "transfer_date",
            role="Property owner",
        ),
    ],
    "mn": [
        Register(
            "Minneapolis area property owners",
            "https://gis.hennepin.us/arcgis/rest/services/"
            "HennepinData/LAND_PROPERTY/MapServer/1",
            ("OWNER_NM",),
            ("HOUSE_NO", "STREET_NM", "MAILING_MUNIC_NM", "", "ZIP_CD"),
            "",
            role="Property owner",
            arcgis=True,
        ),
    ],
    "wa": [
        Register(
            "Seattle payroll",
            "https://cos-data.seattle.gov/resource/2khk-5ukd.json",
            (
                "first_name",
                "last_name",
            ),
            (),
            "",
            job=(
                "job_title",
                "department",
            ),
            works_in=("seattle",),
        ),
        Register(
            "Washington health care licenses",
            "https://data.wa.gov/resource/qxh8-f4bd.json",
            (
                "firstname",
                "lastname",
            ),
            (),
            "lastissuedate",
            job=("credentialtype",),
        ),
        Register(
            "Washington State campaign donations",
            _WA + "kv7h-kjye.json",
            ("contributor_name",),
            (
                "contributor_address",
                "contributor_city",
                "contributor_state",
                "contributor_zip",
            ),
            "receipt_date",
            ("contributor_occupation", "contributor_employer_name"),
        ),
    ],
}


#: one map with all parcels of a state: label, layer, owner, address, year, one line
_PARCEL_MAPS: dict[str, tuple[str, str, str, tuple[str, ...], str, bool]] = {
    "ar": (
        "Arkansas",
        "https://gis.arkansas.gov/arcgis/rest/services/"
        "FEATURESERVICES/Planning_Cadastre/FeatureServer/0",
        "ownername",
        (
            "adrlabel",
            "adrcity",
            "",
            "adrzip5",
        ),
        "",
        False,
    ),
    "fl": (
        "Florida",
        "https://services9.arcgis.com/Gh9awoU677aKree0/arcgis/rest/services/"
        "Florida_Statewide_Parcel_Centroid_Version/FeatureServer/0",
        "OWN_NAME",
        (
            "OWN_ADDR1",
            "OWN_ADDR2",
            "OWN_CITY",
            "OWN_STATE",
            "OWN_ZIPCD",
        ),
        "ASMNT_YR",
        False,
    ),
    "mn": (
        "Minnesota",
        "https://enterprise.gisdata.mn.gov/aghost/rest/services/"
        "us_mn_state_mngeo/plan_parcels_open/FeatureServer/0",
        "owner_name",
        (
            "own_add_l1",
            "own_add_l3",
        ),
        "",
        True,
    ),
    "nc": (
        "North Carolina",
        "https://services.nconemap.gov/secure/rest/services/NC1Map_Parcels/MapServer/0",
        "ownname",
        (
            "mailadd",
            "mcity",
            "mstate",
            "mzip",
        ),
        "",
        False,
    ),
    "vt": (
        "Vermont",
        "https://services1.arcgis.com/BkFxaEFNwHqX3tAw/arcgis/rest/services/"
        "FS_VCGI_OPENDATA_Cadastral_VTPARCELS_poly_standardized_parcels_SP_v1"
        "/FeatureServer/0",
        "OWNER1",
        (
            "ADDRGL1",
            "CITYGL",
            "STGL",
            "ZIPGL",
        ),
        "YEAR",
        False,
    ),
    "co": (
        "Colorado",
        "https://gis.colorado.gov/public/rest/services/"
        "Address_and_Parcel/Colorado_Public_Parcels/FeatureServer/0",
        "owner",
        (
            "ownerAdd",
            "ownAddCty",
            "ownAddStt",
            "ownAddZip",
        ),
        "",
        False,
    ),
    "mt": (
        "Montana",
        "https://services.arcgis.com/qnjIrwR8z5Izc0ij/arcgis/rest/services/"
        "Montana_Cadastral_Framework/FeatureServer/1",
        "OwnerName",
        (
            "OwnerAddress1",
            "OwnerCity",
            "OwnerState",
            "OwnerZipCode",
        ),
        "TaxYear",
        False,
    ),
    "ny": (
        "New York State",
        "https://nysgeohub.ny.gov/arcgis/rest/services/"
        "Parcels/NYS_Tax_Parcel_Centroid_Points/FeatureServer/0",
        "PRIMARY_OWNER",
        (
            "MAIL_ADDR",
            "MAIL_CITY",
            "MAIL_STATE",
            "MAIL_ZIP",
        ),
        "ROLL_YR",
        False,
    ),
}

_GAPS = {
    "co": "no names in 23 of 64 counties, such as El Paso, Fremont and Summit",
    "fl": "only the first owner of each home",
    "mn": "no names in 40 of 87 counties, such as Scott, Stearns and Blue Earth",
}
_SECOND_OWNER = {"co": "owner2", "nc": "ownname2", "ny": "ADD_OWNER", "vt": "OWNER2"}

for _state, (_label, _url, _owner, _place, _year, _one_line) in _PARCEL_MAPS.items():
    REGISTERS.setdefault(_state, []).append(
        Register(
            f"{_label} property owners",
            _url,
            (_owner,),
            _place,
            _year,
            role="Property owner",
            one_line=_one_line,
            arcgis=True,
            second=_SECOND_OWNER.get(_state, ""),
            gap=_GAPS.get(_state, ""),
            couples=_state != "fl",
        )
    )


class StateRegistersInput(BaseModel):
    name: str
    city: str = ""
    state: str = ""
    zip_code: str = ""


class RegisterEntry(BaseModel):
    """The entries of one register with one address."""

    register_name: str
    person: str
    address: str = ""
    jobs: list[str] = []
    first_year: str = ""
    last_year: str = ""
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
    words, family = _words(listed), _words(last)
    if reg.role == "Property owner" and reg.last_first and len(reg.names) == 1:
        _, *others = re.split(r"&|\band\b", listed, flags=re.I)
        if others and words[: len(family)] == family:
            for other in map(_words, others):
                own = other[len(family) :] if other[: len(family)] == family else other
                if any(own[: len(g)] == g for g in map(_words, given_names(first))):
                    return True
    for given in map(_words, given_names(first)):
        if len(reg.names) == 2 or not reg.last_first:
            parts = [
                [w for w in _words(part) if w not in NO_MIDDLE]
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


def _arcgis_query(reg: Register, inp: StateRegistersInput, where: str) -> dict:
    """The query for a map server, only for the area that the user gave."""
    city, zip_code = (reg.place[-1], "") if reg.one_line else reg.place[-3::2]
    near = []
    if inp.city:
        name = inp.city.upper().replace("'", "''")
        near.append(f"upper({city}) LIKE '{name}%'")
    if zip_code:
        # a home in Queens has the city "Flushing" or "Jamaica"
        zips = BOROUGH_ZIPS.get(inp.city.strip().lower(), ())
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


def _read(reg: Register, inp: StateRegistersInput) -> tuple[list[RegisterEntry], bool]:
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
        city = re.sub(
            rf"\s+{state or state_to_abbrev(inp.state)}$", "", city, flags=re.I
        )
        parts = (" ".join(filter(None, street)), city, f"{state} {zip_code}".strip())
        address = ", ".join(filter(None, parts))
        dated = re.search(r"(19|20)\d\d", row.get(reg.date) or "")
        year = dated[0] if dated else ""
        employer = (row.get(reg.job[-1]) or "") if reg.job else ""
        entry = entries.setdefault(
            " ".join(_words(address if reg.place else employer)),
            RegisterEntry(
                register_name=reg.label, person=person, address=address, last_year=year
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


def _providers(inp: StateRegistersInput) -> tuple[list[RegisterEntry], bool]:
    """Health providers of the state; the mailing address is often a home."""
    first, *_, last = fold(inp.name).split()
    params: dict[str, str | int] = {
        "version": "2.1",
        "enumeration_type": "NPI-1",
        "first_name": first,
        "last_name": last,
        "state": state_to_abbrev(inp.state).upper(),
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
                same_area=in_area(city, zip_code, inp.city, inp.zip_code),
            )
    return list(entries.values()), len(rows) == PAGE


class StateRegisters(Tool[StateRegistersInput, StateRegistersOutput]):
    name = "state_registers"
    input_type = "name"
    input_schema = StateRegistersInput
    output_schema = StateRegistersOutput
    #: one open-data host per state or city
    vendor = ""
    timeout_s = 45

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
            )
            for e in out.entries
        ]

    def run_summary(self, out: StateRegistersOutput) -> str:
        near = sum(e.same_area for e in out.entries)
        return f"{near} entries in the same area, {len(out.entries) - near} for others"

    def _run(
        self, inp: StateRegistersInput, log: structlog.stdlib.BoundLogger
    ) -> StateRegistersOutput:
        if len(inp.name.split()) < 2 or not inp.state:
            return StateRegistersOutput()
        registers = REGISTERS.get(state_to_abbrev(inp.state), [])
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
