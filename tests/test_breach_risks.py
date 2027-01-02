"""What a breach lost decides its leak, not only its name."""

import pytest

from eidolon.core.findings import Breach, Credential
from eidolon.core.state import ScanState
from eidolon.pipeline.leaks import leaks_of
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


def test_the_leak_says_how_the_site_stored_the_password():
    leaks = {x.fix.inputs.get("site"): x for x in leaks_of(STATE)}
    # nobody can change a password "for" a collection
    assert leaks["Combo"].leak.startswith("Combo, a collection of stolen logins")
    assert leaks["Combo"].fix.title.startswith("Change each password")
    assert [leaks[x].leak for x in ("OldForum", "NewShop", "GoodShop")] == [
        "OldForum lost the password (in plain text) in 2012",
        "NewShop lost the password in 2025",
        "GoodShop lost the password (hard to crack) in 2026",
    ]


def test_lost_id_numbers_need_a_credit_freeze():
    def forms(place):
        state = STATE.model_copy(update={"location_state": place})
        [leak] = [x for x in leaks_of(state) if "ID numbers" in x.leak]
        return leak.fix.inputs.get("forms", [])

    assert [len(forms(x)) for x in ("", "NY", "Bavaria")] == [3, 4, 0]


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
    "flags, severity",
    [
        ({}, "high"),
        ({"is_verified": False}, "high"),
        ({"is_malware": True}, "high"),
        ({"is_stealer_log": True}, "high"),
        ({"is_spam_list": True}, "low"),
        ({"is_fabricated": True}, "low"),
    ],
)
def test_the_kind_of_a_breach_decides_its_severity(flags, severity):
    found = _hibp("Site", **flags)
    assert found.severity == severity


@pytest.mark.parametrize("year, shown", [("2016", "2016"), ("0000", ""), ("", "")])
def test_a_year_stays_a_year(year, shown):
    out = XposedOrNotOutput(breaches=[XonBreach(name="Site", year=year)])
    assert XposedOrNot().to_findings(out)[0].breach_date == shown
