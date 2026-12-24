"""What a breach lost decides its place in the report, not only its name."""

from datetime import date

from eidolon.analysis.facts import _state_top_risks, score_parts
from eidolon.analysis.remediation import _build_deterministic_remediation
from eidolon.core.findings import Account, Breach, Credential
from eidolon.core.state import ScanState
from eidolon.report.builders import _clues


def _breach(title, year, *lost):
    return Breach(
        title=title,
        dedup_key=title,
        confidence="confirmed",
        breach_date=date(year, 1, 1),
        data_classes=["Email addresses", *lost],
    )


STATE = ScanState(
    raw_input="a@b.com",
    location_state="NY",
    findings=[
        _breach("OldForum", 2012, "Passwords"),
        _breach("NewShop", 2025, "Passwords", "Partial government issued IDs"),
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
    # newest first, and not the one whose hash is already listed
    assert "your password from NewShop, OldForum on" in passwords
    assert ids.startswith("Someone could open credit in your name: BigBank lost")
    assert "from the Newsletter breach" in mail


def test_the_score_counts_what_was_lost():
    parts = dict(score_parts(STATE))
    assert parts["breaches that lost passwords (2)"] == 6
    assert parts["breaches that lost ID numbers (1)"] == 15


def test_lost_id_numbers_need_a_credit_freeze():
    advice = _build_deterministic_remediation(STATE)
    assert len(advice["credit_freeze"]) == 3
    assert "IRS PIN" in advice["identity_fraud_prevention"][0]


def test_an_empty_profile_field_is_no_clue():
    profile = {"country": "XX", "bio": " . ", "city": "Unknown", "fullname": "Jane Doe"}
    account = Account(
        title="X", dedup_key="x", platform="X", url="u", payload={"profile": profile}
    )
    assert _clues(account) == "X: name Jane Doe. u"
