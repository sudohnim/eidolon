"""The domains of an email address or a company."""

from eidolon.analysis.facts import _state_top_risks
from eidolon.core.state import ScanState
from eidolon.sources.whoxy import Whoxy, WhoxyDomain, WhoxyOutput


def test_a_domain_without_an_end_date_is_not_expired():
    ends = {"a.com": "2999-01-01", "b.com": "2001-01-01", "c.de": ""}
    domains = [WhoxyDomain(domain_name=n, expiry_date=e) for n, e in ends.items()]
    out = WhoxyOutput(total_results=3, domains=domains)
    assert Whoxy().run_summary(out) == (
        "3 domains registered - 1 active, 1 expired, 1 without an end date"
    )
    found = Whoxy().to_findings(out)
    assert [f.payload["active"] for f in found] == [True, False, None]
    [risk] = _state_top_risks(ScanState(findings=found))
    assert "b.com" in risk and "c.de" not in risk
