"""The advice, the risks and the score of a scan."""

import os

os.environ.setdefault("TEST_MODE", "true")
os.environ.setdefault("HIBP_API_KEY", "test")
os.environ.setdefault("APIFY_API_TOKEN", "test")
os.environ.setdefault("APIFY_ACTOR_ID", "test")
os.environ.setdefault("SCRAPFLY_API_KEY", "test")


import pytest

from eidolon.analysis.facts import _state_risk_floor  # noqa: E402
from eidolon.analysis.normalize import _clean_addresses, _clean_handles  # noqa: E402
from eidolon.analysis.remediation import _build_deterministic_remediation  # noqa: E402
from eidolon.analysis.summary import analyze  # noqa: E402
from eidolon.core.findings import (
    Account,
    Breach,
    BrokerExposure,
    Credential,
    Finding,
    InfostealerLog,
    PhoneIntel,
)
from eidolon.core.state import Remediation, ScanState  # noqa: E402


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


# ── deterministic remediation ─────────────────────────────────────────────────


def test_monitoring_always_present():
    state = ScanState()
    rem = _build_deterministic_remediation(state)
    assert rem.monitoring  # non-empty regardless of findings


def test_change_passwords_from_breaches():
    state = ScanState()
    state.findings = [
        _breach("LinkedIn", 2012, password_class=True),
        _breach("SomeForum", 2018, password_class=False),
    ]
    rem = _build_deterministic_remediation(state)
    assert rem.change_passwords
    assert "LinkedIn (2012)" in rem.change_passwords[0]
    assert "SomeForum" not in rem.change_passwords[0]  # no password class


def test_enable_2fa_and_reviews_from_active_accounts():
    state = ScanState()
    state.findings = [
        Account(dedup_key="account:spotify", platform="Spotify", active=True),
        Account(dedup_key="account:eventbrite", platform="Eventbrite", active=True),
        Account(dedup_key="account:plurk", platform="Plurk", active=True),
    ]
    rem = _build_deterministic_remediation(state)
    assert "Spotify" in rem.enable_2fa[0]
    assert "Eventbrite" in rem.enable_2fa[0]
    spotify, eventbrite, others, keep = rem.account_hygiene
    assert "Spotify" in spotify and "https://support.spotify.com/" in spotify
    assert "Eventbrite" in eventbrite
    assert "Plurk" in others and "Spotify" not in others
    assert "Sign out" in keep


def test_sim_swap_when_phone_valid():
    state = ScanState()
    state.findings = [
        PhoneIntel(dedup_key="phone:+1555", phone="+1555", line_type="mobile")
    ]
    rem = _build_deterministic_remediation(state)
    assert rem.sim_swap_hardening


def test_broker_optouts_when_brokers_found():
    state = ScanState()
    state.findings = [
        BrokerExposure(dedup_key=f"broker:{d}", broker=d)
        for d in ("a.com", "b.com", "c.com")
    ]
    rem = _build_deterministic_remediation(state)
    assert rem.broker_optouts
    assert "a.com, b.com, c.com" in rem.broker_optouts[0]


def test_malware_comes_before_the_passwords():
    state = ScanState()
    state.findings = [
        InfostealerLog(dedup_key="stealer:pc:2024:RedLine", malware_family="RedLine")
    ]
    rem = _build_deterministic_remediation(state)
    assert "Malware copied" in rem.malware_cleanup[0]
    assert list(Remediation.model_fields)[:2] == [
        "malware_cleanup",
        "change_passwords",
    ]
    assert rem.sim_swap_hardening  # also triggered by stealer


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
    assert out.remediation.change_passwords
    assert out.remediation.monitoring
    assert "29 known breaches" in out.identity_summary


def test_accounts_alone_do_not_make_a_high_score():
    state = ScanState()
    state.findings = [
        Account(dedup_key=f"a{n}", platform=f"Site{n}", active=True) for n in range(50)
    ]
    out = analyze(state)
    assert out.overall_risk_level == "low"
    assert "breach" not in str(out.top_risks)


def _advice(**target):
    from eidolon.core.request import ScanRequest
    from eidolon.pipeline.intake import intake

    return _build_deterministic_remediation(intake(ScanRequest(**target)))


def test_a_us_scan_without_broker_results_gives_the_removal_pages():
    items = _advice(name="Jane Doe", city="Queens", state="NY").broker_optouts
    assert "Spokeo: https://www.spokeo.com/optout" in items
    [family] = [i for i in items if "peopleconnect" in i]
    assert family.startswith("TruthFinder, Intelius, Instant Checkmate, US Search:")


def test_only_california_gets_the_state_deletion_platform():
    ca = _advice(name="Jane Doe", city="Fresno", state="CA").data_removals
    assert "https://privacy.ca.gov/drop/" in ca[0]
    assert not _advice(name="Jane Doe", city="Queens", state="NY").data_removals


@pytest.mark.parametrize(
    "place, says",
    [
        ("CA", "CCPA"),
        ("TX", "law of your state"),
        ("NY", "has no such law"),
        ("Bavaria", "GDPR"),
        ("", "--state"),
    ],
)
def test_the_advice_names_the_law_of_the_place(place, says):
    record = Credential(dedup_key="c", address="1 Elm St, Reno, NV 89501")
    state = ScanState(location_state=place, findings=[record])
    advice = _build_deterministic_remediation(state)
    assert says in advice.data_removals[0]
    laws = [w for w in ("CCPA", "GDPR") if w in str(advice)]
    assert laws == [w for w in ("CCPA", "GDPR") if w == says]
    assert bool(advice.credit_freeze) is (place != "Bavaria")


def test_a_scan_without_an_email_says_what_it_cannot_find():
    def asks(**target):
        return any("--email" in i for i in _advice(**target).monitoring)

    assert asks(name="Jane Doe", city="Queens", state="NY")
    assert not asks(email="jane@example.com")
    assert "broker_optouts" not in _advice(email="jane@example.com")


def test_a_leaked_password_is_in_the_list_once():
    state = ScanState()
    state.findings = [
        Credential(dedup_key="c1", password="hunter2", source_breach="EatStreet"),
        Credential(dedup_key="c2", password_hash="ab" * 16, source_breach="Adobe"),
        Breach(dedup_key="b1", title="Adobe", data_classes=["Passwords"]),
        Breach(dedup_key="b2", title="Trello", data_classes=["Passwords"]),
    ]
    items = _build_deterministic_remediation(state).change_passwords
    assert [i.split(" is public")[0] for i in items] == [
        "Your password from EatStreet",
        "Your password from Adobe",
        "Change your password for Trello",
    ]
    assert "hunter2" not in " ".join(items)
