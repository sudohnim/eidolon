"""One phone number has one form, whoever writes it."""

import pytest

from eidolon.core.findings import Account, Credential
from eidolon.core.phones import e164, numbers_in, shows
from eidolon.core.request import ScanRequest
from eidolon.pipeline.collect import _apply_selector_confidence
from eidolon.pipeline.correlate import new_pivots
from eidolon.pipeline.intake import intake
from eidolon.pipeline.people import contacts
from eidolon.sources.inputs import PhoneInput
from eidolon.sources.libphonenumber import Libphonenumber

OWN = "+14155550100"


@pytest.mark.parametrize(
    "written, number",
    [
        ("(415) 555-0100", OWN),
        ("1 415 555 0100", OWN),
        ("415.555.0100 ext. 12", OWN),
        ("+44 (0)20 7946 0958", "+442079460958"),
        ("020 7946 0958", ""),
        ("555-0100", ""),
        ("0123456789", ""),
        ("her mobile number", ""),
    ],
)
def test_a_number_has_one_form(written, number):
    assert e164(written) == number


@pytest.mark.parametrize("bad", ["020 7946 0958", "123", "+1 555 123 4567"])
def test_a_wrong_number_gives_an_error(bad):
    with pytest.raises(ValueError, match="not a valid phone number.*country code"):
        ScanRequest(phone=bad)
    assert ScanRequest(phone="(415) 555-0100").phone == OWN


def test_a_leaked_copy_of_the_own_number_starts_no_search():
    state = intake(ScanRequest(email="jane@b.com", phone=OWN))
    leaks = [
        Credential(dedup_key=n, email="jane@b.com", phone=n)
        for n in ("415-555-0100", "14155550100", "(212) 555 0101", "2345678901")
    ]
    pivots = new_pivots(state.model_copy(update={"findings": leaks}), set())
    assert [p.value for p in pivots] == ["+12125550101"]


def account(**profile):
    return Account(
        dedup_key="a", platform="A", selector=OWN, payload={"profile": profile}
    )


def test_a_profile_shows_a_number_in_any_form():
    text = "Call 415-555-0100 or +44 20 7946 0958. My id is 2125550101."
    assert numbers_in(text) == {
        OWN: "415-555-0100",
        "+442079460958": "+44 20 7946 0958",
    }
    assert contacts(account(bio=text)) == {OWN, "+442079460958"}
    assert contacts(account(phone="4155550100")) == {OWN}


@pytest.mark.parametrize(
    "text, there",
    [
        ("4155550100", True),
        ("+1 (415) 555-0100", True),
        ("id 94155550100", False),
        ("born 1941, 555 posts, 0100 likes", False),
    ],
)
def test_only_the_whole_number_is_proof(text, there):
    assert shows(text, OWN) == there
    state = intake(ScanRequest(phone=OWN))
    [found], _ = _apply_selector_confidence(state, [account(bio=text)])
    assert (found.confidence == "confirmed") == there


def test_the_number_of_another_country_has_a_zero_at_home():
    assert shows("Tel. 020 7946 0958", "+442079460958")


@pytest.mark.parametrize(
    "number, line, place",
    [
        ("+447400123456", "mobile", "United Kingdom"),
        ("+442079460958", "landline", "London"),
        (OWN, "mobile or landline", "San Francisco"),
        ("+18003569377", "toll-free", ""),
    ],
)
def test_the_library_knows_the_type_of_a_number(number, line, place, monkeypatch):
    monkeypatch.setenv("TEST_MODE", "false")
    out = Libphonenumber().run(PhoneInput(phone=number))
    assert out.line_type == line and place in out.location
