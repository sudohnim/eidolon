"""Open state and city registers: the query, the match and a failed register."""

import httpx
import pytest

from eidolon.core.names import other_middle
from eidolon.core.places import in_area
from eidolon.core.request import ScanRequest
from eidolon.core.state import ScanState
from eidolon.pipeline.decisions import key_of
from eidolon.pipeline.intake import intake
from eidolon.report.builders import _record_groups
from eidolon.sources import state_registers as sr
from eidolon.sources.base import collect
from eidolon.sources.inputs import NameInput
from eidolon.sources.registry import name_input
from eidolon.utils import load_data

ROWS = {
    "e9ss-239a": [
        {
            "flng_ent_first_name": "Jane B",
            "flng_ent_last_name": "O'Neil",
            "flng_ent_add1": "1 Oak St",
            "flng_ent_city": "Astoria",
            "flng_ent_state": "NY",
            "flng_ent_zip": "111022345",
            "sched_date": f"{year}-01-02T00:00:00",
            "emp_occupation": "NURSE",
            "employer": "ACME",
        }
        for year in (2025, 2021)
    ],
    "rwbv-mz6z": [
        {"commission_holder_name": "JANE MCO'NEIL", "term_issue_date": "2025"},
        {"commission_holder_name": "JANE O'NEIL", "term_issue_date": "2024"},
    ],
    "yg7h-zjbf": [
        {"license_holder_name": "ONEIL JANE B", "license_expiration_date": "2027"},
        {"license_holder_name": "O'NEIL JANET", "license_expiration_date": "2027"},
    ],
}


@pytest.fixture
def scan(monkeypatch):
    monkeypatch.setenv("TEST_MODE", "false")

    def run(broken=(), providers=(), state="NY"):
        def answer(request):
            if request.url.host == "npiregistry.cms.hhs.gov":
                return httpx.Response(
                    400 if "all" in broken else 200, json={"results": providers}
                )
            dataset = request.url.path.split("/")[-1].removesuffix(".json")
            if dataset == "query":
                return httpx.Response(
                    400 if "all" in broken else 200, json={"features": []}
                )
            assert "O''NEIL" in request.url.params["$where"]
            if dataset in broken or "all" in broken:
                return httpx.Response(400)
            return httpx.Response(200, json=ROWS.get(dataset, []))

        transport = httpx.MockTransport(answer)
        monkeypatch.setattr(sr, "client", lambda **_: httpx.Client(transport=transport))
        inp = NameInput(name="Jane B O'Neil", city="Queens", state=state)
        return collect(sr.StateRegisters(), inp)

    return run


def test_a_payroll_entry_shows_the_job_and_the_employer(scan, monkeypatch):
    def rows(agencies):
        return [
            {
                "first_name": "JANE",
                "last_name": "O'NEIL",
                "fiscal_year": "2024",
                "title_description": "NURSE",
                "agency_name": agency,
            }
            for agency in agencies
        ]

    monkeypatch.setitem(ROWS, "k397-673e", rows(["PARKS", "CHILDREN'S SVCS"]))
    paid = [f for f in scan().findings if f.register_name == "New York City payroll"]
    assert [f.shows for f in paid] == ["Nurse at Parks", "Nurse at Children's Svcs"]
    assert {f.confidence.value for f in paid} == {"possible"}
    assert key_of(paid[0]) == "parks"
    state = ScanState(findings=paid)
    (group,) = _record_groups(state)
    assert group.items[0] == "Nurse at Parks (New York City payroll, 2024)"

    # this many employers are many people with one name
    monkeypatch.setitem(ROWS, "k397-673e", rows("ABCDEF"))
    paid = [f for f in scan().findings if f.register_name == "New York City payroll"]
    assert {f.confidence.value for f in paid} == {"unverified"}


def test_entries_group_by_address_and_other_names_are_dropped(scan):
    result = scan()
    near, *far = result.findings
    assert near.address == "1 Oak St, Astoria, NY 11102"
    assert (near.years, near.jobs) == ("2021-2025", ["Nurse at Acme"])
    assert near.confidence.value == "possible"
    assert [f.person for f in far] == ["JANE O'NEIL", "ONEIL JANE B"]
    assert {f.confidence.value for f in far} == {"unverified"}
    assert not result.detail


def test_the_new_york_city_registers_show_homes_and_buildings(scan, monkeypatch):
    who = {"owner_s_first_name": "JANE", "owner_s_last_name": "O'NEIL"}
    building = {"house__": "5", "street_name": "ASH ST", "borough": "QUEENS"}
    dates = ("2019-01-02", "03/04/1999")
    permits = [{**who, **building, "issuance_date": d} for d in dates]
    lot = {"address": "7 FIR ST", "borough": "QN", "zipcode": "11102"}
    landlord = {"firstname": "Jane", "lastname": "O'Neil", "type": "HeadOfficer"}
    monkeypatch.setitem(ROWS, "ipu4-2q9a", permits)
    monkeypatch.setitem(ROWS, "64uk-42ks", [{**lot, "ownername": "JANE O'NEIL"}])
    monkeypatch.setitem(ROWS, "feu5-w2e2", [{**landlord, "businesscity": "QUEENS"}])
    near = {f.address: f for f in scan().findings if f.confidence.value == "possible"}
    assert near["5 ASH ST, QUEENS"].years == "1999-2019"
    assert near["7 FIR ST, QN 11102"].jobs == ["Property owner"]
    assert near["QUEENS"].jobs == ["Head Officer"]


@pytest.mark.parametrize(
    "place, parts",
    [
        (["1 Elm St\nWills Point, TX 75169"], "1 Elm St|Wills Point|TX|75169"),
        (["2 Oak Rd, Dover, DE 19901 US"], "2 Oak Rd|Dover|DE|19901"),
        (["3 Ash", "BATON ROUGE, LA 70802-1"], "3 Ash|BATON ROUGE|LA|70802"),
        (["4 Fir Ln"], "4 Fir Ln|||"),
        ([""], "|||"),
    ],
)
def test_a_place_in_one_line_gives_its_parts(place, parts):
    assert sr._split_place(place) == parts.split("|")


@pytest.mark.parametrize("state, upper", [("FL", False), ("NC", True)])
def test_a_parcel_map_is_searched_in_the_given_area(monkeypatch, state, upper):
    [reg] = [r for r in sr.REGISTERS[state.lower()] if r.arcgis]
    values = ["O'NEIL JANE & BOB", "1 Elm St", *[""] * (len(reg.place) - 4)]
    row = dict(zip((*reg.names, *reg.place), [*values, "Reno", state, 33101.0]))
    asked = []

    def answer(request):
        asked.append(request.url.params["where"])
        return httpx.Response(200, json={"features": [{"attributes": row}]})

    transport = httpx.MockTransport(answer)
    monkeypatch.setattr(sr, "client", lambda **_: httpx.Client(transport=transport))
    inp = NameInput(name="Jane O'Neil", city="Reno", state=state)
    [entry], more = sr._read(reg, inp)
    assert entry.address == f"1 Elm St, Reno, {state} 33101"
    assert entry.same_area and not more
    assert "O''NEIL JANE%" in asked[0] and "LIKE 'RENO%'" in asked[0]
    assert ("upper(" in asked[0]) is upper


def test_a_town_next_to_queens_is_not_in_queens():
    assert in_area("Glen Oaks", "11004", "Queens")
    assert not in_area("Franklin Square", "11010", "Queens")


def test_a_map_without_all_counties_says_so(scan):
    assert "no names in 40 of 87 counties" in scan(state="MN").detail


def test_a_borough_is_searched_by_its_zip_codes():
    [reg] = [r for r in sr.REGISTERS["ny"] if r.arcgis]
    inp = NameInput(name="Jane Doe", city="Queens", state="NY")
    where = sr._arcgis_query(reg, inp, "1=1")["where"]
    assert "MAIL_ZIP LIKE '113%'" in where and "MAIL_ZIP LIKE '%'" not in where


@pytest.mark.parametrize(
    "listed, found",
    [
        ("DOE JOHN & JANE", True),
        ("Doe, John W and Doe, Jane L", True),
        ("DOE JANE L", True),
        ("DOE JOHN & JANET", False),
        ("ROE JOHN & JANE", False),
        ("ROE JANE & DOE JOHN", False),
    ],
)
def test_the_second_owner_of_a_home_is_found(listed, found):
    reg = sr._forms(sr.REGISTERS["fl"][0])[0]
    assert sr._is_person(reg, listed, "Jane", "Doe") is found
    payroll = sr.replace(reg, role="", arcgis=False)
    assert sr._is_person(payroll, listed, "Jane", "Doe") is (listed == "DOE JANE L")


def test_a_parcel_map_is_searched_for_both_owners():
    reg = next(r for r in sr.REGISTERS["ny"] if r.arcgis)
    where = " OR ".join(sr._where(f, "Jane", "Doe") for f in sr._forms(reg))
    assert "upper(ADD_OWNER) like 'DOE JANE%'" in where
    assert "upper(PRIMARY_OWNER) like 'DOE%& JANE%'" in where
    assert "upper(PRIMARY_OWNER) like 'JANE %DOE'" in where


def test_an_error_of_a_parcel_map_is_not_an_empty_result(monkeypatch):
    transport = httpx.MockTransport(lambda _: httpx.Response(200, json={"error": {}}))
    monkeypatch.setattr(sr, "client", lambda **_: httpx.Client(transport=transport))
    inp = NameInput(name="Jane Doe", city="Reno", state="FL")
    with pytest.raises(KeyError):
        sr._read(sr.REGISTERS["fl"][0], inp)


def test_a_failed_register_is_not_a_clean_result(scan):
    assert "notaries failed" in scan(broken=("rwbv-mz6z",)).detail
    assert scan(broken=("all",)).status == "error"


def test_a_state_without_an_open_register_uses_the_national_one(scan):
    provider = {
        "number": "1",
        "basic": {
            "first_name": "JANE",
            "last_name": "O'NEIL",
            "enumeration_date": "2010-02-03",
            "last_updated": "2024-05-06",
        },
        "taxonomies": [
            {"desc": "Physical Therapist", "primary": True},
            {"desc": None, "primary": True},
        ],
        "addresses": [
            {
                "address_1": "2 Elm St",
                "city": "QUEENS",
                "state": "GA",
                "postal_code": "331010000",
            }
        ],
    }
    result = scan(providers=[provider], state="GA")
    [found] = result.findings
    assert found.address == "2 Elm St, QUEENS, GA 33101"
    assert (found.jobs, found.years) == (["Physical Therapist"], "2010-2024")
    assert "no open register for this state" in result.detail


@pytest.mark.parametrize("place, runs", [({"state": "TX"}, True), ({}, False)])
def test_a_name_needs_a_state(place, runs):
    state = intake(ScanRequest(name="Jane Doe", email="jane@b.com", **place))
    result = collect(sr.StateRegisters(), name_input(state))
    assert (result.status == "ok") is runs
    assert runs or result.detail == "not checked - it needs a state"


def test_a_very_large_register_is_searched_for_recent_years(monkeypatch):
    seen = []

    def answer(request):
        seen.append(request.url.params["$where"])
        row = {"owner_address_name": "JANE A DOE", "owner_address_zipcode_1": "6001.0"}
        return httpx.Response(200, json=[row])

    transport = httpx.MockTransport(answer)
    monkeypatch.setattr(sr, "client", lambda **_: httpx.Client(transport=transport))
    [cook] = [r for r in sr.REGISTERS["il"] if r.recent_only]
    entries, _ = sr._read(cook, NameInput(name="Jane Doe", state="IL"))
    assert seen[0].startswith("year in('20")
    assert entries[0].address == "06001"


@pytest.mark.parametrize(
    "name, listed, other",
    [
        ("John A Smith", "SMITH JOHN B", True),
        ("John A Smith", "SMITH, JOHN ALAN", False),
        ("John Alan Smith", "John A Smith", False),
        ("John Alan Smith", "SMITH JOHN ALBERT", True),
        ("John A Smith", "SMITH JOHN", False),
        ("John A Smith", "SMITH JOHN JR", False),
        ("John A Smith", "SMITH JOHN & MARY B", False),
        ("Mary A Smith", "SMITH JOHN C & MARY B", True),
        ("John A Smith", "SMITH JACK B", True),
        ("John Smith", "SMITH JOHN B", False),
        # a profile can show one word as its name
        ("jane", "Jane Q Doe", False),
        ("", "Jane Q Doe", False),
    ],
)
def test_another_middle_name_is_another_person(name, listed, other):
    assert other_middle(name, listed) is other


@pytest.mark.parametrize(
    "listed, found",
    [
        ("Jane J Doe Trust", True),
        ("JANE DOE & NEIL DOE", True),
        ("JANE & NEIL DOE", True),
        ("JANE A & NEIL DOE", True),
        ("JANE ROE & NEIL DOE TRUST", False),
        ("JANE ROE & NEIL DOE", False),
        ("JANE DOE ROE", False),
    ],
)
def test_a_name_with_more_after_it_is_found(listed, found):
    reg = sr._forms(sr.REGISTERS["mn"][0])[1]
    assert not reg.last_first
    assert "like 'JANE %DOE %'" in sr._where(reg, "Jane", "Doe")
    assert sr._is_person(reg, listed, "Jane", "Doe") is found


def test_florida_is_not_searched_for_couples():
    where = {s: sr._where(sr.REGISTERS[s][0], "Jane", "Doe") for s in ("fl", "mt")}
    assert "%& JANE" not in where["fl"] and "%& JANE" in where["mt"]


def test_each_register_says_who_holds_it():
    data = load_data("registers.json")
    labels = [r["label"] for r in data["registers"]]
    urls = [r["url"] for r in data["registers"] if "url" in r]
    assert len(set(labels)) == len(labels) and len(set(urls)) == len(urls)
    for register in data["registers"]:
        assert register["holder"] and register["kind"] in data["kinds"]
        assert register.get("page", "https://").startswith("https://")
    assert {sr.PROVIDERS_LABEL, "US election donations"} <= set(labels)
