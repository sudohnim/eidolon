"""Accounts found by the real name on the profile, and the place."""

import httpx
import pytest

from eidolon.core.names import same_person
from eidolon.core.request import ScanRequest
from eidolon.pipeline.collect import _apply_selector_confidence
from eidolon.pipeline.intake import intake
from eidolon.report.builders import _clues
from eidolon.sources import github
from eidolon.sources import name_search as ns
from eidolon.sources.base import collect
from eidolon.sources.inputs import NameInput
from eidolon.sources.registry import name_input

GITHUB_USERS = {
    "janecodes": {"name": "Jane B. Doe", "location": "Brooklyn, NYC"},
    "janet": {"name": "Janet Doe", "location": "New York"},
    "far": {"name": "Jane Doe", "location": "Paris, TX"},
}
STACK_USERS = [
    ("Jane Doe", "Astoria, NY"),
    ("Jane Doe", None),
    ("Jane Doe", "H&#224; N&#7897;i"),
]


def _researcher(orcid_id, name, school, city, region):
    given, _, family = name.partition(" ")
    hit = {"orcid-id": orcid_id, "given-names": given, "family-names": family}
    address = {"city": city, "region": region, "country": "US"}
    org = {"name": school, "address": address}
    entry = {"education-summary": {"organization": org, "role-title": "PhD"}}
    parts = {"educations": {"affiliation-group": [{"summaries": [entry]}]}}
    return {**hit, "institution-name": [school]}, {
        "employments": {"affiliation-group": []},
        **parts,
    }


RESEARCHERS = {
    "1": _researcher("1", "Jane Doe", "Example College", "New York", "NY"),
    "2": _researcher("2", "Jane Doe", "Far College", "Reno", "NV"),
}


@pytest.fixture
def scan(monkeypatch):
    monkeypatch.setenv("TEST_MODE", "false")

    def run(broken=()):
        def answer(request):
            if request.url.host in broken:
                return httpx.Response(403, json={})
            if request.url.host == "api.stackexchange.com":
                items = [
                    {"display_name": n, "location": p, "link": f"https://so.com/{i}"}
                    for i, (n, p) in enumerate(STACK_USERS)
                ]
                return httpx.Response(200, json={"items": items})
            if request.url.host == "pub.orcid.org":
                part = request.url.path.split("/")[2]
                hits = [hit for hit, _ in RESEARCHERS.values()]
                body = {"expanded-result": hits, "num-found": 2}
                if part in RESEARCHERS:
                    body = RESEARCHERS[part][1]
                return httpx.Response(200, json=body)
            if request.url.path == "/search/users":
                items = [{"login": login} for login in GITHUB_USERS]
                return httpx.Response(200, json={"items": items})
            login = request.url.path.split("/")[-1]
            user = {**GITHUB_USERS[login], "html_url": f"https://github.com/{login}"}
            return httpx.Response(200, json=user)

        transport = httpx.MockTransport(answer)
        for module in (ns, github):
            monkeypatch.setattr(
                module, "client", lambda: httpx.Client(transport=transport)
            )
        state = intake(ScanRequest(name="Jane Doe", city="Queens", state="NY"))
        result = collect(ns.NameSearch(), name_input(state))
        found, _ = _apply_selector_confidence(state, result.findings)
        return result, found

    return run


def test_the_name_and_the_place_must_match(scan):
    _, found = scan()
    assert [f.url for f in found] == [
        "https://github.com/janecodes",
        "https://so.com/0",
        "https://orcid.org/1",
    ]
    school = 'the school "Example College (PhD)"'
    assert school in _clues(found[-1].model_copy(update={"selector": "x"}))
    # a namesake can live in the same city
    assert {f.confidence.value for f in found} == {"possible"}


def test_a_site_that_fails_is_named(scan):
    result, _ = scan(broken=("api.github.com",))
    assert result.status == "ok" and "GitHub failed" in result.detail
    result, _ = scan(
        broken=("api.github.com", "api.stackexchange.com", "pub.orcid.org")
    )
    assert result.status == "error"


def test_a_name_without_a_place_is_not_searched():
    no_place = ScanRequest(name="Jane Doe", email="jane@b.com")
    result = collect(ns.NameSearch(), name_input(intake(no_place)))
    assert result.detail == "not checked - it needs a city or a state"


def test_one_word_is_no_full_name():
    result = collect(ns.NameSearch(), NameInput(name="Jane", state="NV"))
    assert result.detail == "not checked - it needs a first and a last name"


@pytest.mark.parametrize(
    "location, near",
    [("Reno, NV", True), ("nevada", True), ("Renove, France", False), ("env", False)],
)
def test_place(location, near):
    inp = NameInput(name="Jane Doe", city="Reno", state="NV")
    assert ns._is_near(location, inp) is near


@pytest.mark.parametrize(
    "name, listed",
    [
        ("José Núñez", "JOSE NUNEZ"),
        ("Thu Đặng", "THU DANG"),
        ("Jo O’Neil", "JO O'NEIL"),
    ],
)
def test_accents_do_not_hide_a_person(name, listed):
    assert same_person(name, listed)
