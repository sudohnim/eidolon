import httpx
import pytest
import structlog

from eidolon.core.findings import Account, Finding
from eidolon.core.state import ScanState
from eidolon.sources import commoncrawl
from eidolon.sources.base import collect
from eidolon.sources.commoncrawl import (
    CommonCrawl,
    CommonCrawlInput,
    CommonCrawlOutput,
    MatchedProperty,
    _query_target,
)
from eidolon.sources.registry import commoncrawl_input


class TestCommonCrawlTool:
    def test_available_no_key(self):
        # No API key required - always available.
        assert CommonCrawl().available() is True

    def test_output_schema(self):
        output = CommonCrawl().run(CommonCrawlInput(targets=["janedoe.com"]))
        assert output.present is True
        assert output.total_captures == 31
        assert output.index_id == "CC-MAIN-2026-22"
        assert len(output.matched) == 2

    def test_matched_property_fields(self):
        output = CommonCrawl().run(CommonCrawlInput(targets=["janedoe.com"]))
        first = output.matched[0]
        assert first.target == "janedoe.com"
        assert first.capture_count == 27
        assert first.sample_url == "https://janedoe.com/about"

    def test_input_value_joins_targets(self):
        tool = CommonCrawl()
        value = tool._input_value(CommonCrawlInput(targets=["a.com", "b.com"]))
        assert value == "a.com, b.com"

    def test_empty_output_default(self):
        # The empty output models the "nothing found / skipped" shape.
        out = CommonCrawlOutput()
        assert out.present is False
        assert out.matched == []
        assert out.total_captures == 0


CAPTURES = (
    '{"url": "https://janedoe.com/", "timestamp": "20260101000000"}\n'
    '{"url": "https://janedoe.com/about", "timestamp": "20260102000000"}\n'
)


@pytest.mark.parametrize(
    "status, body, expected",
    [
        (200, CAPTURES, "matched"),
        (404, "", "absent"),
        (200, "   ", "absent"),
        (504, "", "error"),
        (200, "<html>", "error"),
        (None, "", "error"),
    ],
)
def test_only_an_answer_says_that_a_site_is_absent(monkeypatch, status, body, expected):
    def answer(request):
        if status is None:
            raise httpx.ConnectError("down")
        return httpx.Response(status, text=body)

    transport = httpx.MockTransport(answer)
    monkeypatch.setattr(
        commoncrawl, "client", lambda **_: httpx.Client(transport=transport)
    )
    log = structlog.get_logger()
    got, prop = _query_target("https://index.example/cdx", "janedoe.com", log)
    assert got == expected
    assert (prop and prop.capture_count) == (2 if expected == "matched" else None)


class TestTargetDerivation:
    def _targets(self, state):
        inp = commoncrawl_input(state)
        return list(inp.targets) if inp is not None else []

    def test_no_candidates_returns_empty(self):
        state = ScanState()
        assert self._targets(state) == []

    def _domain_finding(self, domain: str) -> Finding:
        return Finding(
            kind="registered_domain",
            dedup_key=f"domain:{domain}",
            title=domain,
            payload={"domain": domain},
        )

    def test_whoxy_domains_first(self):
        state = ScanState(
            findings=[
                self._domain_finding("janedoe.com"),
                self._domain_finding("jd.io"),
            ],
        )
        targets = self._targets(state)
        assert targets[:2] == ["janedoe.com", "jd.io"]

    def test_maigret_profile_urls_included(self):
        state = ScanState(
            findings=[
                Account(
                    confidence="confirmed",
                    dedup_key="account:github",
                    platform="GitHub",
                    url="https://github.com/jdoe",
                )
            ],
        )
        assert "https://github.com/jdoe" in self._targets(state)

    def test_blackbird_probe_urls_filtered(self):
        # Internal API probe URLs (api., /lookup, ?email=) are dropped by _clean_url.
        state = ScanState(
            findings=[
                Account(
                    confidence="confirmed",
                    dedup_key="account:adobe",
                    platform="Adobe",
                    url="https://auth.services.adobe.com/api/users/lookup",
                ),
                Account(
                    confidence="confirmed",
                    dedup_key="account:real",
                    platform="Real",
                    url="https://realprofile.example/jdoe",
                ),
            ],
        )
        targets = self._targets(state)
        assert "https://realprofile.example/jdoe" in targets
        assert all("lookup" not in x for x in targets)

    def test_dedupe_and_cap_at_five(self):
        state = ScanState(
            findings=[self._domain_finding(f"site{i}.com") for i in range(8)]
            + [self._domain_finding("SITE0.com")],  # case-insensitive dup
        )
        targets = self._targets(state)
        assert len(targets) == 5
        # case-insensitive dedupe kept only the first "site0.com"
        assert sum(x.lower() == "site0.com" for x in targets) == 1


class TestCommonCrawlNode:
    def test_skips_when_no_targets(self):
        state = ScanState()
        inp = commoncrawl_input(state)
        assert inp is None  # not applicable -> absent from coverage

    def test_runs_and_stores_result_in_test_mode(self):
        # With a candidate target, the node runs the tool (TEST_MODE fixture) and
        # stores its result.
        state = ScanState(
            findings=[
                Finding(
                    kind="registered_domain",
                    dedup_key="domain:janedoe.com",
                    title="janedoe.com",
                    payload={"domain": "janedoe.com"},
                )
            ],
        )
        from eidolon.pipeline.schedule import scan_node

        out = scan_node(state)
        assert "commoncrawl" in out.results
        assert out.results["commoncrawl"].status == "ok"
        assert out.results["commoncrawl"].summary.startswith(
            "present in the public web archive"
        )


def test_matched_property_model_defaults():
    m = MatchedProperty(target="x.com")
    assert m.capture_count == 0
    assert m.sample_url == ""


@pytest.mark.parametrize("broken", ["collinfo", "/cdx"])
def test_an_index_without_an_answer_is_an_error(broken, monkeypatch):
    monkeypatch.setenv("TEST_MODE", "false")

    def answer(request):
        if broken in str(request.url):
            raise httpx.ConnectError("down")
        index = {"id": "CC-1", "cdx-api": "https://index.example/cdx"}
        return httpx.Response(200, json=[index])

    transport = httpx.MockTransport(answer)
    monkeypatch.setattr(
        commoncrawl, "client", lambda **_: httpx.Client(transport=transport)
    )
    result = collect(CommonCrawl(), CommonCrawlInput(targets=["a.com"]))
    assert (result.status, result.findings) == ("error", [])
