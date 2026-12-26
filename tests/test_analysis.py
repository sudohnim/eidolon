"""The advice, the risks and the score of a scan."""

import os

os.environ.setdefault("TEST_MODE", "true")
os.environ.setdefault("HIBP_API_KEY", "test")
os.environ.setdefault("APIFY_API_TOKEN", "test")
os.environ.setdefault("APIFY_ACTOR_ID", "test")
os.environ.setdefault("SCRAPFLY_API_KEY", "test")


from eidolon.analysis.facts import _state_risk_floor  # noqa: E402
from eidolon.analysis.normalize import _clean_addresses, _clean_handles  # noqa: E402
from eidolon.analysis.summary import analyze  # noqa: E402
from eidolon.core.findings import (
    Account,
    Breach,
    Credential,
    Finding,
    InfostealerLog,
)
from eidolon.core.state import ScanState  # noqa: E402


def test_clean_handles_drops_junk():
    out = _clean_handles(
        [
            "ramiemilo",
            "1",
            "NTraditional",
            "na",
            "ab",
            "ramiemilo",
            "rmilo12648, 1",  # DeHashed packs multiple values into one string
            "4f58e43bfe5c7268b1238f341",  # hex hash / DB id, not a username
        ]
    )
    assert "ramiemilo" in out
    assert "NTraditional" in out
    assert "rmilo12648" in out  # split out of the comma-packed value
    assert "1" not in out  # all-digits (even when packed with a real handle)
    assert "na" not in out  # noise word
    assert "ab" not in out  # too short
    assert "4f58e43bfe5c7268b1238f341" not in out  # hash-like
    assert out.count("ramiemilo") == 1  # deduped
    assert out.count("rmilo12648") == 1


def test_clean_addresses_keeps_real_drops_geo_fragments():
    addrs = [
        "519 Idaho Ave Apt 4, Santa Monica, 90403",
        "US, san diego ca us 92115",
        "us, ca, 803, los angeles, 90013",
    ]
    out = _clean_addresses(addrs)
    assert out == ["519 Idaho Ave Apt 4, Santa Monica, 90403"]


# ── top risks ───────────────────────────────────────────────────────


def _breach(name: str, year: int | None = None, password_class: bool = False) -> Breach:
    return Breach(
        dedup_key=f"breach:{name}",
        title=name,
        breach_date=str(year or ""),
        data_classes=(
            ["Email addresses", "Passwords"] if password_class else ["Email addresses"]
        ),
    )


def test_top_risks_come_from_the_findings_only():
    state = ScanState()
    state.findings = [
        _breach("Trello"),
        Credential(dedup_key="c", password="hunter2", source_breach="EatStreet"),
        InfostealerLog(dedup_key="s"),
        Finding(
            kind="registered_domain",
            dedup_key="d",
            payload={"domain": "old.example", "expiry_date": "2020-01-01"},
        ),
    ]
    risks = analyze(state).top_risks
    for risk, word in zip(
        risks, ["malware", "EatStreet", "old.example", "Trello"], strict=True
    ):
        assert word in risk
    assert "hunter2" not in str(risks)


def _breach_heavy_state() -> ScanState:
    state = ScanState()
    state.findings = [
        _breach("Adobe", 2013, password_class=True),
        Account(dedup_key="account:spotify", platform="Spotify", active=True),
    ]
    # 29 breaches total (Adobe + 28 more) to cross the high-risk floor
    state.findings += [
        _breach(f"Filler{i}", 2015 + (i % 5), password_class=(i % 2 == 0))
        for i in range(28)
    ]
    # breach dumps expose 9 plaintext + 24 hashed passwords
    state.findings += [
        Credential(
            dedup_key=f"credential:db:x@x.com:{i}:pw:h{i}",
            source_breach="db",
            password="plain",  # type: ignore[arg-type]
        )
        for i in range(9)
    ]
    state.findings += [
        Credential(
            dedup_key=f"credential:db:x@x.com:{i}:hash:h{i}",
            source_breach="db",
            password_hash="a" * 32,
        )
        for i in range(24)
    ]
    return state


def test_state_risk_floor_high_for_breach_heavy_target():
    assert _state_risk_floor(_breach_heavy_state()) >= 67
    assert _state_risk_floor(ScanState()) == 0


def test_a_scan_with_many_breaches_has_a_high_score_and_each_section():
    out = analyze(_breach_heavy_state())
    assert out.overall_risk_level == "high"
    assert out.what_is_known.breach_history
    assert out.what_is_known.credentials_exposed
    assert "29 known breaches" in out.identity_summary


def test_accounts_alone_do_not_make_a_high_score():
    state = ScanState()
    state.findings = [
        Account(dedup_key=f"a{n}", platform=f"Site{n}", active=True) for n in range(50)
    ]
    out = analyze(state)
    assert out.overall_risk_level == "low"
    assert "breach" not in str(out.top_risks)
