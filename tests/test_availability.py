"""Unconfigured tools must report 'skipped', never a false 'found nothing'."""

import httpx
import pytest

from eidolon import config
from eidolon.core.state import ScanState
from eidolon.report import build_report_model, render_markdown, render_pdf
from eidolon.sources.base import collect, run_to_result
from eidolon.sources.broker_scan import BrokerScan, BrokerScanInput
from eidolon.sources.hibp import Hibp, HibpInput
from eidolon.sources.phone import PhoneInput, PhoneLookup
from eidolon.sources.public_records import PublicRecords, PublicRecordsInput
from eidolon.sources.whoxy import Whoxy, WhoxyInput
from eidolon.sources.xposedornot import XposedOrNot, XposedOrNotInput

HIBP = HibpInput(input_type="email", value="a@b.com")
BROKER = BrokerScanInput(input_type="name", value="Jane Doe")


@pytest.fixture
def vendor(monkeypatch):
    """Real mode, no keys, and every HTTP call answered by ``vendor["reply"]``."""
    box = {"reply": httpx.Response(401, json={})}

    def handle(self, request):
        r = box["reply"]
        return httpx.Response(r.status_code, content=r.content, request=request)

    monkeypatch.setenv("TEST_MODE", "false")
    for key in config.SOURCE_KEYS:
        monkeypatch.setenv(key, "")
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", handle)
    return box


def test_unconfigured_tool_is_skipped_not_empty(monkeypatch):
    # Real mode (not TEST_MODE) + missing key -> skipped, with a helpful reason.
    monkeypatch.setenv("TEST_MODE", "false")
    monkeypatch.delenv("HIBP_API_KEY", raising=False)

    r = run_to_result(Hibp(), HibpInput(input_type="email", value="a@b.com"))

    assert r.status == "skipped"
    assert r.success is True  # not an error — just not run
    assert r.data == {}
    assert "HIBP_API_KEY" in (r.error or "")  # tells the user which key to set


def test_skip_reason_names_missing_key(monkeypatch):
    monkeypatch.delenv("HIBP_API_KEY", raising=False)
    assert Hibp().available() is False
    assert "HIBP_API_KEY" in Hibp().skip_reason()

    monkeypatch.setenv("HIBP_API_KEY", "x")
    assert Hibp().available() is True


def test_configured_tool_runs_ok(monkeypatch):
    monkeypatch.setenv("TEST_MODE", "true")  # fixture path
    r = run_to_result(Hibp(), HibpInput(input_type="email", value="a@b.com"))
    assert r.status == "ok"
    assert r.success is True


def test_env_template_comment_is_not_a_key(monkeypatch):
    monkeypatch.setenv("HIBP_API_KEY", "# haveibeenpwned.com/API/Key (paid)")
    assert Hibp().available() is False


def test_env_template_has_no_inline_comments():
    from dotenv import dotenv_values

    template = dotenv_values(".env.example")
    assert {k: template[k] for k in config.SOURCE_KEYS} == dict.fromkeys(
        config.SOURCE_KEYS, ""
    )


def test_rejected_key_is_skipped_and_never_shown(vendor, monkeypatch):
    monkeypatch.setenv("HIBP_API_KEY", "s3cret")
    sr = collect(Hibp(), HIBP)
    assert (sr.status, sr.locked_keys) == ("skipped", {"HIBP_API_KEY": "rejected"})
    assert "s3cret" not in sr.model_dump_json()


def test_whoxy_reports_a_bad_key_inside_http_200(vendor, monkeypatch):
    monkeypatch.setenv("WHOXY_API_KEY", "s3cret")
    inp = WhoxyInput(email="a@b.com")

    body = {"status": 0, "status_reason": "Incorrect API Key"}
    vendor["reply"] = httpx.Response(200, json=body)
    assert collect(Whoxy(), inp).locked_keys == {"WHOXY_API_KEY": "rejected"}

    body = {"status": 0, "status_reason": "Reverse WHOIS Retrieval Failed"}
    vendor["reply"] = httpx.Response(200, json=body)
    assert collect(Whoxy(), inp).status == "error"


def test_keyless_source_403_stays_an_error(vendor):
    vendor["reply"] = httpx.Response(403, json={})
    sr = collect(XposedOrNot(), XposedOrNotInput(email="a@b.com"))
    assert (sr.status, sr.locked_keys) == ("error", {})


@pytest.mark.parametrize(
    "tool, inp, keys",
    [
        (
            BrokerScan,
            BROKER,
            {"APIFY_API_TOKEN", "APIFY_ACTOR_ID", "SCRAPFLY_API_KEY"},
        ),
        (
            PublicRecords,
            PublicRecordsInput(name="Jane Doe"),
            {"COURTLISTENER_API_TOKEN", "OPENCORPORATES_API_KEY"},
        ),
    ],
)
def test_composite_without_any_key_is_skipped(vendor, tool, inp, keys):
    sr = collect(tool(), inp)
    assert sr.status == "skipped"
    assert set(sr.locked_keys) == keys


def test_composite_with_one_vendor_still_names_the_locked_one(vendor, monkeypatch):
    monkeypatch.setenv("COURTLISTENER_API_TOKEN", "x")
    vendor["reply"] = httpx.Response(200, json={"results": []})
    sr = collect(PublicRecords(), PublicRecordsInput(name="Jane Doe"))
    assert (sr.status, sr.locked_keys) == ("ok", {"OPENCORPORATES_API_KEY": "missing"})


def test_composite_is_an_error_when_every_vendor_fails(vendor, monkeypatch):
    monkeypatch.setenv("SCRAPFLY_API_KEY", "s3cret")
    vendor["reply"] = httpx.Response(500, json={})
    sr = collect(BrokerScan(), BROKER)
    assert sr.status == "error"
    assert "s3cret" not in sr.model_dump_json()


def test_phone_runs_offline_and_names_the_numverify_key(vendor):
    sr = collect(PhoneLookup(), PhoneInput(phone="+14155552671"))
    assert (sr.status, sr.locked_keys) == ("ok", {"NUMVERIFY_API_KEY": "missing"})


def test_report_opens_with_the_skipped_sources(vendor, tmp_path):
    pypdf = pytest.importorskip("pypdf")
    state = ScanState(raw_input="a@b.com", results={"hibp": collect(Hibp(), HIBP)})
    model = build_report_model(state)

    md = render_markdown(model)
    assert model.section_titles()[0] == "SKIPPED: Subscription or API Key Needed"
    assert "HIBP_API_KEY is not set. Paid subscription: https://haveibeen" in md

    render_pdf(model, tmp_path / "r.pdf")
    page = pypdf.PdfReader(tmp_path / "r.pdf").pages[0].extract_text()
    assert "HIBP_API_KEY is not set" in page
    assert "SKIPPED. HIBP_API_KEY is not set." in state.skipped_sources()[0]
