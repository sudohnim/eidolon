"""XposedOrNot - free keyless breach source; fixture → findings mapping."""

import httpx
import pytest

from eidolon.core.findings import Breach, Severity
from eidolon.sources.base import collect
from eidolon.sources.inputs import EmailInput
from eidolon.sources.xposedornot import XposedOrNot, XposedOrNotOutput


def test_always_available_no_key():
    # free/keyless - must run even with no env configured
    assert XposedOrNot().available() is True


def test_fixture_maps_to_breach_findings():
    sr = collect(XposedOrNot(), EmailInput(email="a@b.com"))
    assert sr.status == "ok"
    breaches = [f for f in sr.findings if isinstance(f, Breach)]
    assert {b.title for b in breaches} == {"LinkedIn", "Dropbox"}
    # password-class breaches rank HIGH
    linkedin = next(b for b in breaches if b.title == "LinkedIn")
    assert linkedin.severity == Severity.HIGH
    assert linkedin.breach_date == "2016"
    assert "Passwords" in linkedin.data_classes
    assert linkedin.dedup_key == "breach:LinkedIn"


def test_to_findings_skips_nameless_and_dedups_key():
    out = XposedOrNotOutput.model_validate(
        {"breach_count": 1, "breaches": [{"name": "", "year": "2020"}]}
    )
    assert XposedOrNot().to_findings(out) == []  # nameless breach dropped


def _ask(vendor, reply):
    vendor["reply"] = reply
    return collect(XposedOrNot(), EmailInput(email="a@b.com"))


def test_the_answer_of_the_vendor_becomes_breaches(vendor):
    details = [
        {
            "breach": "Canva",
            "xposed_date": "2019",
            "xposed_data": "Email addresses;Passwords; ",
            "password_risk": "hardtocrack",
            "domain": "canva.com",
        },
        {"breach": "Combo List", "xposed_date": "unknown", "xposed_data": None},
    ]
    body = {"ExposedBreaches": {"breaches_details": details}}
    canva, combo = _ask(vendor, httpx.Response(200, json=body)).findings
    assert (canva.title, canva.breach_date, canva.severity) == ("Canva", "2019", "high")
    assert canva.data_classes == ["Email addresses", "Passwords"]
    assert canva.payload == {"password_risk": "hardtocrack"}
    assert (combo.breach_date, combo.severity) == ("", "medium")
    assert combo.payload == {"collection": True}


@pytest.mark.parametrize(
    "reply, status",
    [
        (httpx.Response(404), "ok"),
        (httpx.Response(200, json={"Error": "Not found"}), "ok"),
        (httpx.Response(200, json={"ExposedBreaches": None}), "ok"),
        (httpx.Response(500), "error"),
    ],
)
def test_an_email_without_a_breach_is_not_an_error(vendor, reply, status):
    result = _ask(vendor, reply)
    assert (result.status, result.findings) == (status, [])
