"""What a breach lost decides its place in the report, not only its name."""

import pytest

from eidolon.analysis.facts import (
    _state_identity_summary,
    _state_top_risks,
    _state_what_is_known,
    lost_data,
    score_parts,
)
from eidolon.analysis.threat import mitre_node
from eidolon.core.findings import Account, Breach, Credential
from eidolon.core.merge import merge_findings
from eidolon.core.state import ScanState
from eidolon.pipeline.leaks import leaks_of
from eidolon.report.builders import _clues
from eidolon.sources.hibp import BreachRecord, Hibp, HibpOutput
from eidolon.sources.xposedornot import XonBreach, XposedOrNot, XposedOrNotOutput


def _breach(title, year, *lost, storage="", collection=False):
    return Breach(
        payload={"password_risk": storage, "collection": collection},
        title=title,
        dedup_key=title,
        confidence="confirmed",
        breach_date=str(year),
        data_classes=["Email addresses", *lost],
    )


STATE = ScanState(
    location_state="NY",
    findings=[
        _breach("OldForum", 2012, "Passwords", storage="plaintext"),
        _breach("GoodShop", 2026, "Passwords", storage="hardtocrack"),
        _breach("NewShop", 2025, "Passwords", "Partial government issued IDs"),
        _breach("Combo", 2023, "Passwords", collection=True),
        _breach("BigBank", 2024, "Social security numbers"),
        _breach("Newsletter", 2020),
        _breach("Dumped", 2021, "Passwords"),
        Credential(
            title="Dumped",
            dedup_key="c",
            confidence="confirmed",
            source_breach="Dumped",
            password_hash="x",
        ),
    ],
)


def test_the_worst_loss_comes_first():
    hashed, passwords, ids, mail = _state_top_risks(STATE)
    assert "crack your password from Dumped" in hashed
    # worst storage first, and not the one whose hash is already listed
    assert "your password from OldForum, NewShop, Combo and 1 more on" in passwords
    assert passwords.endswith("their users, 1 of them in plain text.")
    assert ids.startswith("Someone could open credit in your name: BigBank lost")
    assert "from the Newsletter breach" in mail


def test_one_site_is_not_many_sites():
    state = ScanState(findings=[_breach("Old", 2012, "Passwords", storage="plaintext")])
    [risk] = _state_top_risks(state)
    assert risk.endswith("This site lost the passwords of its users, in plain text.")


def test_the_score_counts_what_was_lost():
    parts = dict(score_parts(STATE))
    # the hash of Dumped has its own points
    assert parts["passwords lost in 5 breaches"] == 5 + 3 + 3 + 1
    assert parts["ID numbers lost in 1 breach"] == 15


def test_the_leak_says_how_the_site_stored_the_password():
    leaks = {x.fix.inputs.get("site"): x for x in leaks_of(STATE)}
    # nobody can change a password "for" a collection
    assert leaks["Combo"].leak.startswith("Combo, a collection of stolen logins")
    assert leaks["Combo"].fix.title.startswith("Change each password")
    assert [leaks[x].leak for x in ("OldForum", "NewShop", "GoodShop")] == [
        "OldForum lost your password (in plain text) in 2012",
        "NewShop lost your password in 2025",
        "GoodShop lost your password (hard to crack) in 2026",
    ]


def test_lost_id_numbers_need_a_credit_freeze():
    def forms(place):
        state = STATE.model_copy(update={"location_state": place})
        [leak] = [x for x in leaks_of(state) if "ID numbers" in x.leak]
        return leak.fix.inputs.get("forms", [])

    assert [len(forms(x)) for x in ("", "NY", "Bavaria")] == [3, 4, 0]


def test_an_empty_profile_field_is_no_clue():
    profile = {"country": "XX", "bio": " . ", "city": "Unknown", "fullname": "Jane Doe"}
    account = Account(
        title="X", dedup_key="x", platform="X", url="u", payload={"profile": profile}
    )
    assert _clues(account) == 'X shows the name "Jane Doe". u'


def test_a_breach_without_a_site_is_a_collection():
    out = XposedOrNotOutput(
        breaches=[
            XonBreach(name="Combo", password_risk="plaintext"),
            XonBreach(name="Shop", domain="shop.com"),
        ]
    )
    combo, shop = XposedOrNot().to_findings(out)
    assert combo.payload == {"password_risk": "plaintext", "collection": True}
    assert shop.payload == {}


def _hibp(name, **flags):
    record = BreachRecord(
        name=name,
        domain="a.com",
        data_classes=["Passwords"],
        **{"is_verified": True, **flags},
    )
    [found] = Hibp().to_findings(HibpOutput(breaches=[record]))
    return found


@pytest.mark.parametrize(
    "flags, severity, note",
    [
        ({}, "high", ""),
        ({"is_verified": False}, "high", "Nobody could prove"),
        ({"is_malware": True}, "high", "Malware on computers"),
        ({"is_spam_list": True}, "low", "A list for spam"),
        ({"is_fabricated": True}, "low", "this data is false"),
    ],
)
def test_the_kind_of_a_breach_decides_its_severity(flags, severity, note):
    found = _hibp("Site", **flags)
    assert found.severity == severity
    assert note in lost_data(found)


def test_false_data_is_no_risk():
    false = _hibp("Site", is_fabricated=True)
    out = XposedOrNotOutput(
        breaches=[XonBreach(name="Site", data_classes=["Passwords"])]
    )
    for findings in ([false], merge_findings([false], XposedOrNot().to_findings(out))):
        [breach] = findings
        assert breach.severity == "low"
        state = ScanState(findings=findings)
        assert score_parts(state) == [] == _state_top_risks(state)
        assert leaks_of(state) == []
        assert "is false" in _state_what_is_known(state).breach_history[0]


@pytest.mark.parametrize("year, shown", [("2016", "2016"), ("0000", ""), ("", "")])
def test_a_year_stays_a_year(year, shown):
    out = XposedOrNotOutput(breaches=[XonBreach(name="Site", year=year)])
    assert XposedOrNot().to_findings(out)[0].breach_date == shown


def test_the_summary_says_what_was_lost():
    assert _state_identity_summary(STATE) == (
        "Your data is in 7 known breaches: 5 lost passwords (1 in plain text), "
        "1 lost ID numbers. Leaked records show your passwords: 1 scrambled."
    )


def test_the_breach_list_says_what_each_site_lost():
    known = _state_what_is_known(STATE).breach_history
    assert known[:2] == [
        "BigBank (2024): social security numbers",
        "OldForum (2012): passwords in plain text",
    ]
    assert known[-1] == "Newsletter (2020)"


def test_the_attacks_cover_id_numbers_and_fake_messages(monkeypatch):
    monkeypatch.setenv("TEST_MODE", "false")
    attacks = {t.technique_id: t for t in mitre_node(STATE).mitre_techniques}
    assert attacks["T1589"].evidence == ["BigBank"]
    assert attacks["T1566"].evidence == ["BigBank", "Newsletter"]
    assert attacks["T1110.004"].evidence[0] == "OldForum"
