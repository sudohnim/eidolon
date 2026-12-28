"""NVD and CVE.org: which CVEs match a product version."""

import httpx
import pytest

from eidolon.sources import cve_org, nvd
from eidolon.sources.base import collect
from eidolon.sources.cve_org import CveOrg, CveOrgInput
from eidolon.sources.nvd import Nvd, NvdInput

APACHE = "cpe:/a:apache:http_server:2.4.7"


@pytest.fixture(autouse=True)
def live_path(monkeypatch):
    monkeypatch.setenv("TEST_MODE", "false")
    monkeypatch.setenv("NVD_API_KEY", "")
    monkeypatch.setattr(nvd.time, "sleep", lambda s: None)


def serve(monkeypatch, module, handler):
    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(
        module, "client", lambda **kw: httpx.Client(transport=transport)
    )


def record(cve_id, product="Apache HTTP Server", rule=None, **extra):
    entry = {
        "vendor": "Apache Software Foundation",
        "product": product,
        "versions": [{"status": "affected", **(rule or {})}],
    }
    return {
        "cve": {
            "id": cve_id,
            "descriptions": [{"lang": "en", "value": "A flaw."}],
            "affected": [{"affectedData": [entry]}],
            **extra,
        }
    }


def test_nvd_joins_the_version_match_and_the_cve_org_range(monkeypatch):
    metric = {"cvssData": {"baseScore": 9.0, "baseSeverity": "CRITICAL"}}
    by_version = [
        record(
            "CVE-2021-40438",
            metrics={"cvssMetricV31": [metric]},
            cisaExploitAdd="2021-12-01",
            configurations=[],
        )
    ]
    by_name = by_version + [
        record("CVE-2026-0001", rule={"version": "2.4.0", "lessThanOrEqual": "2.4.71"}),
        record("CVE-2026-0002", rule={"version": "2.4.50", "lessThan": "2.4.71"}),
        record("CVE-2026-0003", product="Apache Camel", rule={"version": "2.4.7"}),
        record("CVE-2026-0004", rule={"version": "n/a"}),
        record("CVE-2014-0001", rule={"version": "2.4.7"}, configurations=[]),
    ]
    asked = []

    def handler(request):
        asked.append(dict(request.url.params))
        found = by_version if "cpeName" in request.url.params else by_name
        return httpx.Response(
            200, json={"totalResults": len(found), "vulnerabilities": found}
        )

    serve(monkeypatch, nvd, handler)
    sr = collect(Nvd(), NvdInput(cpe=APACHE))

    assert asked[0]["cpeName"] == "cpe:2.3:a:apache:http_server:2.4.7:*:*:*:*:*:*:*"
    assert asked[1]["keywordSearch"] == "apache http server"
    assert [f.cve_id for f in sr.findings] == ["CVE-2021-40438", "CVE-2026-0001"]
    worst = sr.findings[0]
    assert (worst.cvss, worst.severity.value, worst.exploited) == (
        9.0,
        "critical",
        True,
    )
    assert sr.summary == "2 possible CVEs, 1 without a clear version"


def test_nvd_follows_a_vendor_that_changed_its_name(monkeypatch):
    new = "cpe:2.3:a:f5:nginx:1.25.3:*:*:*:*:*:*:*"
    names = [(new, False), (new.replace("f5", "nginx"), True)]

    def handler(request):
        params = request.url.params
        if request.url.path.endswith("cpes/2.0"):
            assert params["cpeMatchString"] == "cpe:2.3:a:*:nginx:1.25.3"
            cpes = [{"cpe": {"cpeName": n, "deprecated": old}} for n, old in names]
            return httpx.Response(200, json={"products": cpes})
        hit = params.get("cpeName") == new
        found = [record("CVE-2025-23419", configurations=[])] if hit else []
        return httpx.Response(200, json={"totalResults": 1, "vulnerabilities": found})

    serve(monkeypatch, nvd, handler)
    sr = collect(Nvd(), NvdInput(cpe="cpe:/a:igor_sysoev:nginx:1.25.3"))
    assert [f.cve_id for f in sr.findings] == ["CVE-2025-23419"]


def test_nvd_reads_every_page(monkeypatch):
    def handler(request):
        if request.url.path.endswith("cpes/2.0"):
            return httpx.Response(200, json={"products": []})
        start = int(request.url.params["startIndex"])
        rule = {"version": "*"}
        found = [record(f"CVE-2026-{start:04d}", rule=rule)]
        return httpx.Response(
            200, json={"totalResults": 4001, "vulnerabilities": found}
        )

    serve(monkeypatch, nvd, handler)
    sr = collect(Nvd(), NvdInput(cpe=APACHE))
    assert [f.cve_id for f in sr.findings] == [
        "CVE-2026-0000",
        "CVE-2026-2000",
        "CVE-2026-4000",
    ]


def test_a_rejected_nvd_key_is_locked_and_a_failure_is_an_error(monkeypatch):
    headers = {"message": "Invalid apiKey."}
    serve(monkeypatch, nvd, lambda r: httpx.Response(404, headers=headers))
    sr = collect(Nvd(), NvdInput(cpe=APACHE))
    assert (sr.status, sr.locked_keys) == ("skipped", {"NVD_API_KEY": "rejected"})

    serve(monkeypatch, nvd, lambda r: httpx.Response(503))
    assert collect(Nvd(), NvdInput(cpe=APACHE)).status == "error"


@pytest.mark.parametrize(
    "rule, version, expected",
    [
        ({"version": "0", "lessThan": "10.1"}, "10.1p1", False),
        ({"version": "0", "lessThanOrEqual": "10.6"}, "10.6p1", True),
        ({"version": "0", "lessThan": "9.3p2"}, "9.3p1", True),
        ({"version": "1.0", "lessThan": "2.0"}, "2.0rc1", True),
        ({"version": "1.0.2a", "lessThan": "1.0.2zb"}, "1.0.2g", True),
        ({"version": ">= 0.34.0, < 0.61.0"}, "0.61.0", False),
        ({"version": "<= 2.2.0"}, "2.1", True),
        ({"version": "2.4"}, "2.4.0", True),
        ({"version": "2.4.10", "lessThan": "*"}, "2.4.9", False),
        ({"version": "6.8", "lessThanOrEqual": "*"}, "6.9", True),
        ({"version": "*"}, "2.4", True),
        ({"version": "unspecified", "lessThan": "2.4"}, "2.3", None),
        ({"version": "unspecified", "lessThan": "2.4"}, "2.5", False),
        ({"version": "n/a"}, "1.0", None),
    ],
)
def test_version_ranges(rule, version, expected):
    assert nvd._in_range(rule, version) is expected


def test_an_unaffected_rule_wins_over_an_affected_default():
    fixed = {"version": "3.1", "lessThan": "*", "status": "unaffected"}
    entry = {"defaultStatus": "affected", "versions": [fixed]}
    assert nvd._is_affected(entry, "3.0") is True
    assert nvd._is_affected(entry, "3.2") is False


def test_cve_org_reads_scores_and_reports_what_it_could_not_read(monkeypatch):
    kev = {"other": {"type": "kev"}}
    score = {"cvssV3_1": {"baseScore": 7.5, "baseSeverity": "HIGH"}}
    cna = {"descriptions": [{"lang": "en-US", "value": "A\nflaw."}]}
    body = {
        "cveMetadata": {"state": "PUBLISHED"},
        "containers": {"cna": cna, "adp": [{"metrics": [score, kev]}]},
    }

    def handler(request):
        ok = request.url.path.endswith("CVE-2021-41773")
        return httpx.Response(200, json=body) if ok else httpx.Response(404)

    serve(monkeypatch, cve_org, handler)
    ids = ["CVE-2021-41773", "CVE-1999-99999", "../../etc"]
    sr = collect(CveOrg(), CveOrgInput(cve_ids=ids))
    (f,) = sr.findings
    assert (f.cvss, f.severity.value, f.exploited, f.summary) == (
        7.5,
        "high",
        True,
        "A flaw.",
    )
    assert sr.summary == "1 CVE records, 1 not read"

    sr = collect(CveOrg(), CveOrgInput(cve_ids=ids[1:]))
    assert sr.status == "error"
