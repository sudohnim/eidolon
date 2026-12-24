"""The facts and the LLM digest must read the fields that the sources fill."""

import re
import shlex
from datetime import date

import pytest

from eidolon.analysis.digest import _build_analysis_digest, build_narrative_digest
from eidolon.analysis.facts import (
    _claim_is_ungrounded,
    _has_address,
    _state_identity_summary,
    _state_top_risks,
    _state_what_is_known,
    place_key,
)
from eidolon.analysis.remediation import _build_deterministic_remediation
from eidolon.core.findings import (
    Account,
    Breach,
    BrokerExposure,
    Confidence,
    Credential,
    PersonRecord,
)
from eidolon.core.state import ScanState, WhatIsKnown
from eidolon.report.builders import build_report_model

STATE = ScanState(
    raw_input="email:jane@b.com",
    findings=[
        Breach(dedup_key="b", title="Adobe", breach_date=date(2013, 10, 4)),
        Account(dedup_key="a", platform="Spotify", active=True),
        Account(dedup_key="u", platform="Guess", active=False),
        BrokerExposure(dedup_key="s", broker="Spokeo", data_points=["age"]),
        Credential(
            dedup_key="c",
            username="janed92",
            password="s3cret",
            source_breach="Canva",
            address="12 Oak St, Reno, NV",
        ),
    ],
)


def test_digest_has_the_facts_and_no_password():
    digest = _build_analysis_digest(STATE)
    for fact in ("Adobe (2013-10-04)", "Spotify", "Spokeo: age", "janed92", "12 Oak"):
        assert fact in digest
    assert "unknown" not in digest and "s3cret" not in digest


def test_what_is_known_fills_the_report_sections():
    known = _state_what_is_known(STATE)
    assert set(known) == set(WhatIsKnown.model_fields)
    assert known["breach_history"] == ["Adobe (2013)"]
    assert known["platforms_with_accounts"] == ["Spotify"]
    assert known["credentials_exposed"] == ["Canva: 1 leaked password(s)"]
    assert _has_address(STATE)


def test_an_unproven_account_is_never_stated_as_yours():
    probable = Account(dedup_key="a", platform="Trello", confidence="probable")
    state = ScanState(raw_input="x", findings=[probable])
    assert _build_analysis_digest(state) == "No findings."
    assert "Trello" in (text := _state_identity_summary(state))
    assert "we cannot prove it" in text
    todo = _build_deterministic_remediation(state)
    assert not todo.get("enable_2fa")
    assert todo["account_hygiene"] == [
        "If these accounts are yours, turn on two-step login or delete them: Trello"
    ]


def test_the_llm_does_not_get_unverified_findings():
    guess = Account(
        dedup_key="a", title="A", platform="Stranger", confidence="unverified"
    )
    digest = _build_analysis_digest(ScanState(raw_input="x", findings=[guess]))
    assert digest == "No findings."


def test_a_long_list_of_sites_is_a_number_in_the_summary():
    many: list = [
        Account(dedup_key=f"a{n}", platform=f"Site{n}", confidence=Confidence.POSSIBLE)
        for n in range(6)
    ]
    assert "Accounts on 6 sites" in _state_identity_summary(
        ScanState(raw_input="", findings=many)
    )
    assert "Site1, Site2" in _state_identity_summary(
        ScanState(raw_input="", findings=many[:3])
    )


def test_the_narrative_gets_records_and_says_what_is_not_proven():
    def record(key: str, level: str) -> PersonRecord:
        return PersonRecord(
            dedup_key=key, address=key, register_name="Donations", confidence=level
        )

    maybe = Account(dedup_key="a", platform="Telegram", confidence="possible")
    findings = [record("1 Elm St", "confirmed"), record("2 Oak St", "possible"), maybe]
    digest = build_narrative_digest(ScanState(raw_input="x", findings=findings))
    proven, unproven = digest.split("NOT PROVEN")
    assert "1 Elm St" in proven
    assert "2 Oak St" in unproven and "Telegram" in unproven


def test_an_account_is_not_a_breach():
    assert _claim_is_ungrounded("Your Spotify account has been compromised.", STATE)
    assert not _claim_is_ungrounded(
        "Adobe leaked your data. You also have a Spotify account.", STATE
    )


def test_a_breach_can_hold_a_physical_address():
    text = "A breach exposed your physical address."
    breach = Breach(dedup_key="b", title="ADT", data_classes=["Physical addresses"])
    assert not _claim_is_ungrounded(text, ScanState(raw_input="x", findings=[breach]))
    breach.data_classes = ["Passwords"]
    assert _claim_is_ungrounded(text, ScanState(raw_input="x", findings=[breach]))


@pytest.mark.parametrize(
    "register, address, steps",
    [
        ("Florida property owners", "1 Elm St, Reno, NV", "tax bill|later|threatens"),
        ("New York notaries", "1 Elm St, Reno, NV", "later|threatens"),
        ("Chicago payroll", "", "later"),
    ],
)
def test_the_steps_match_the_type_of_the_register(register, address, steps):
    record = PersonRecord(
        dedup_key="r", register_name=register, address=address, confidence="possible"
    )
    advice = _build_deterministic_remediation(
        ScanState(raw_input="", findings=[record])
    )
    found = advice["public_registers"]
    assert len(found) == len(steps.split("|"))
    assert all(word in step for word, step in zip(steps.split("|"), found))
    record.confidence = Confidence.UNVERIFIED
    assert "public_registers" not in _build_deterministic_remediation(
        ScanState(raw_input="", findings=[record])
    )


def test_many_namesakes_give_no_single_address_as_the_risk():
    def home(n: int, register: str = "Florida property owners") -> PersonRecord:
        return PersonRecord(
            dedup_key=f"{register}{n}",
            register_name=register,
            address=f"{n} Elm {'St' if n % 2 else 'Street'}, Reno, NV 89501",
            confidence="possible",
        )

    few = ScanState(raw_input="", findings=[home(1), home(2), home(2, "Donations")])
    assert "2 Elm Street" in _state_top_risks(few)[0]
    many = ScanState(raw_input="", findings=[home(n) for n in range(1, 25)])
    assert "24 addresses" in _state_top_risks(many)[0]


def test_one_home_in_two_registers_is_one_line_and_one_search():
    def entry(register: str, address: str, job: str) -> PersonRecord:
        return PersonRecord(
            dedup_key=register,
            register_name=register,
            address=address,
            jobs=[job],
            years="2024",
            confidence="possible",
        )

    state = ScanState(
        raw_input="Pat Doe",
        classifications=[{"type": "name", "value": "Pat Doe", "raw": "Pat Doe"}],
        findings=[
            entry("Owners", "7 Elm Ln, Reno, NV 89501", "Property owner"),
            entry("Donations", "7 Elm Lane, Reno, NV 89501", "Teacher at Acme"),
        ],
    )
    model = build_report_model(state)
    groups = {g.title: g.items for g in model.known_groups + model.next_scan}
    listed = groups["Public Records With Your Name, in Your Area"]
    assert listed[0] == (
        "7 Elm Ln, Reno, NV 89501. Property owner; Teacher at Acme "
        "(Owners, 2024; Donations, 2024)"
    )
    searches = " ".join(groups["Look for Yourself"])
    assert "Acme" in searches and "Property" not in searches
    assert searches.count("Google, for 7 Elm") == 1


def test_homes_on_two_numbered_streets_stay_apart():
    def key(address: str) -> str:
        return place_key(PersonRecord(dedup_key="r", address=address))

    assert key("100 5th St, Reno, NV 89501") != key("100 6th St, Reno, NV 89501")
    assert key("12-34 99th St, Queens, NY 11101") == key("1234 99TH STREET, NY 11101")


def test_the_report_gives_the_command_to_decide():
    record = PersonRecord(dedup_key="r", address="1 Elm St", confidence="possible")
    state = ScanState(
        raw_input="Pat O'Doe",
        classifications=[{"type": "name", "value": "Pat O'Doe", "raw": "Pat O'Doe"}],
        location_state="NV",
        findings=[record],
    )

    def command() -> list[str]:
        groups = {g.title: g.items for g in build_report_model(state).next_scan}
        found = groups.get("Say What Is Yours")
        return shlex.split(found[2].partition(": ")[2]) if found else []

    assert command()[3:7] == ["--name", "Pat O'Doe", "--state", "NV"]
    assert command()[-4:] == ["--mine", "YOURS", "--not-mine", "NOT_YOURS"]
    record.confidence = Confidence.CONFIRMED
    assert not command()


def test_the_command_to_decide_runs_for_each_target():
    from eidolon.main import _build_parser

    targets = {
        "email": "pat@example.com",
        "phone": "+14155550100",
        "name": "Pat O'Doe",
        "username": "patdoe",
        "org": "example.com",
    }

    def groups(kinds):
        state = ScanState(
            raw_input="x",
            classifications=[
                {"type": k, "value": targets.get(k, k), "raw": k} for k in kinds
            ],
            location_city="Reno",
            location_state="NV",
            location_zip="89501",
            authorization={"operator": "Pat O'Doe", "reason": "self audit"},
            findings=[
                Account(dedup_key="a", url="https://a.com/x", confidence="possible")
            ],
        )
        return {g.title: g.items for g in build_report_model(state).next_scan}

    title = "Say What Is Yours"
    args = _build_parser().parse_args(
        shlex.split(groups(targets)[title][2].partition(": ")[2])[3:]
    )
    assert (args.email, args.name) == (targets["email"], targets["name"])
    assert (args.phone, args.username) == (targets["phone"], targets["username"])
    assert args.org == ["example.com"] and args.zip == "89501"
    assert (args.mine, args.not_mine) == (["YOURS"], ["NOT_YOURS"])
    assert args.authorized_by == "Pat O'Doe" and args.reason == "self audit"
    assert title not in groups(["scope"])


@pytest.mark.parametrize("kind, missing", [("email", "--name"), ("name", "--email")])
def test_the_report_says_which_input_is_missing(kind, missing):
    state = ScanState(
        raw_input="x", classifications=[{"type": kind, "value": "x", "raw": "x"}]
    )
    steps = _build_deterministic_remediation(state)["monitoring"]
    added = " ".join(s for s in steps if s.startswith("Add your"))
    assert re.findall("--email|--name", added) == [missing]
