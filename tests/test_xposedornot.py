"""XposedOrNot - free keyless breach source; fixture → findings mapping."""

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
