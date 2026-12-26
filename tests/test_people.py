"""Results that share facts are one person, and a common name needs more facts."""

import pytest

from eidolon.analysis.facts import score_parts
from eidolon.core.findings import (
    Account,
    BrokerExposure,
    BrokerRecord,
    Confidence,
    Credential,
    PersonRecord,
)
from eidolon.core.request import ScanRequest
from eidolon.pipeline.intake import intake
from eidolon.pipeline.matching import match_node
from eidolon.pipeline.people import _home, namesakes
from eidolon.report.builders import build_report_model


@pytest.fixture(autouse=True)
def output(tmp_path, monkeypatch):
    monkeypatch.setenv("RESULTS_OUTPUT_PATH", str(tmp_path))


HOME = "12 Oak St, Albany, NY 12207"


def resolve(*findings, **target):
    state = intake(ScanRequest(**target))
    return match_node(state.model_copy(update={"findings": list(findings)}))


def record(address=HOME, person="Jane Doe", key="r", **fields) -> PersonRecord:
    return PersonRecord(
        dedup_key=key, register_name="Voters", person=person, address=address, **fields
    )


def account(name="Jane Doe", site="GitHub", **profile) -> Account:
    return Account(
        dedup_key=site,
        platform=site,
        url=f"https://{site}.com/x",
        confidence="unverified",
        payload={"profile": {"fullname": name, **profile}},
    )


def levels(state):
    return [f.confidence.value for f in state.findings]


def test_a_common_name_has_more_namesakes():
    order = ["Jane Smith", "Jane Doe", "Jane Quackenbush", "Jane Zzyzx"]
    assert sorted(order, key=namesakes, reverse=True) == order


@pytest.mark.parametrize(
    "name, level", [("John Smith", "possible"), ("Ada Quackenbush", "probable")]
)
def test_a_rare_name_needs_fewer_facts(name, level):
    found = account(name, location="New York", company="Walmart")
    state = resolve(found, name=name, state="NY", employers=["Walmart"])
    assert levels(state) == [level]


def test_strangers_with_a_common_name_give_no_points():
    homes = (HOME, "9 Elm St, Buffalo, NY 14201", "77 Pine St, Queens, NY 11101")
    found = [record(h, "John Smith", h) for h in homes]
    state = resolve(*found, name="John Smith", state="NY")
    assert score_parts(state) == []
    text = str(build_report_model(state).known_groups)
    assert "About 1,100 others can fit as well." in text


def test_a_street_address_chooses_the_person_on_a_broker_page():
    young, old = (
        BrokerRecord(name="Jane Doe", age="34", addresses=["12 OAK STREET, 12207"]),
        BrokerRecord(name="Jane Doe", age="71", addresses=["9 Elm St, 14201"]),
    )
    page = BrokerExposure(dedup_key="b", broker="Broker", records=[old, young])
    mine = record(confidence="confirmed")
    state = resolve(page, mine, name="Jane Doe", state="NY")
    assert levels(state) == ["probable", "confirmed"]
    assert state.findings[0].records == [young]
    assert state.findings[0].payload["same_as"] == {"street address": ["Voters"]}


@pytest.mark.parametrize(
    "email, level", [("jane@b.com", "probable"), ("other@b.com", "possible")]
)
def test_the_address_in_an_own_leak_proves_a_register_entry(email, level):
    leak = Credential(dedup_key="c", email=email, address=HOME)
    state = resolve(leak, record(), email="jane@b.com", name="Jane Doe", state="NY")
    assert levels(state)[1] == level


@pytest.mark.parametrize(
    "name, level",
    [("", "probable"), ("DOE, JANE", "probable"), ("Rob Roe", "possible")],
)
def test_a_leak_with_another_name_proves_nothing(name, level):
    leak = Credential(dedup_key="c", email="jane@a.com", address=HOME, name=name)
    state = resolve(record(), leak, name="Jane Doe", state="NY", email="jane@a.com")
    assert levels(state)[0] == level


def test_the_facts_of_a_proven_profile_prove_the_next_one():
    facts = {"location": "Austin, TX", "company": "Acme Rockets"}
    own = account(site="Gravatar", **facts).model_copy(
        update={"confidence": Confidence.CONFIRMED}
    )
    state = resolve(
        own, account(**facts), account("Pat Roe", "X", **facts), email="j@b.com"
    )
    assert levels(state) == ["confirmed", "probable", "unverified"]


def test_a_register_can_write_the_last_name_first():
    mine = record(person="DOE, JANE", confidence="confirmed", jobs=["Cook at Zyx Bar"])
    other = record("9 Elm St, Troy, NY 12180", "DOE, JANE", "o", confidence="possible")
    other.jobs = mine.jobs
    state = resolve(mine, other, name="Jane Doe", state="NY")
    assert levels(state) == ["confirmed", "probable"]


def test_a_parent_at_the_same_address_is_another_person():
    son = record(person="John Q Doe", key="son", confidence="confirmed")
    father = record(person="John R Doe", key="father", confidence="possible")
    state = resolve(son, father, name="John Doe", state="NY")
    assert levels(state) == ["confirmed", "possible"]


@pytest.mark.parametrize(
    "address, home",
    [
        ("12-34 N 31st Ave Apt 4, Astoria, NY 11102", ("1234", "31st", "11102")),
        ("12 Oak St, Albany, NY", ("12", "oak", "albany")),
        ("PO Box 12, Albany, NY 12207", None),
        ("12 Oak St", None),
    ],
)
def test_the_parts_of_an_address(address, home):
    assert _home(address) == home
