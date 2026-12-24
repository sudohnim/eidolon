"""Gravatar and PGP parse the live response shape and feed later steps."""

import httpx
import pytest

from eidolon.core.findings import Account, Confidence, Finding
from eidolon.core.registry import resolve_name
from eidolon.core.state import ScanState, SourceResult
from eidolon.pipeline import collect as mod
from eidolon.pipeline.classify import intake_node
from eidolon.pipeline.correlate import _extract_deterministic_pivots
from eidolon.sources.base import collect
from eidolon.sources.gravatar import Gravatar, GravatarInput
from eidolon.sources.pgp import Pgp, PgpInput, PgpOutput


def _serve(monkeypatch, status, body):
    def handle(self, request):
        return httpx.Response(status, json=body, request=request)

    monkeypatch.setenv("TEST_MODE", "false")
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", handle)


GRAVATAR = {
    "entry": [
        {
            "profileUrl": "https://gravatar.com/janed",
            "preferredUsername": "janed92",
            "displayName": "Jane Doe",
            "accounts": [
                {"name": "X", "username": "jd", "url": "https://x.com/jd"},
                {
                    "name": "GitHub",
                    "username": "janecodes",
                    "url": "https://github.com/janecodes",
                    "verified": True,
                },
            ],
        }
    ]
}


def test_gravatar_gives_a_name_and_usernames_to_search(monkeypatch):
    _serve(monkeypatch, 200, GRAVATAR)
    state = intake_node(ScanState(raw_input="email:jane@b.com"))
    sr = collect(Gravatar(), GravatarInput(email="jane@b.com"))
    found, _ = mod._apply_selector_confidence(state, sr.findings)
    state = state.model_copy(update={"findings": found})

    accounts = state.findings_of(Account)
    # the unverified X link is left out
    assert [a.platform for a in accounts] == ["Gravatar", "GitHub"]
    assert all(a.confidence == Confidence.CONFIRMED for a in accounts)
    assert resolve_name(state) == "Jane Doe"
    pivots = [p["value"] for p in _extract_deterministic_pivots(state)]
    assert pivots == ["janed92", "janecodes"]


def test_a_name_match_never_lowers_the_confidence():
    state = intake_node(ScanState(raw_input="email:jane@b.com\nname:Jane Doe"))
    account = Account(
        dedup_key="a",
        confidence=Confidence.CONFIRMED,
        selector="jane@b.com",
        payload={"profile": {"fullname": "Jane Doe"}},
    )
    [found], _ = mod._apply_selector_confidence(state, [account])
    assert found.confidence == Confidence.CONFIRMED


def test_pgp_reads_names_and_other_emails(monkeypatch):
    def key(*ids):
        return {"userIDs": [{"keywords": i} for i in ids]}

    mine = key("Jane Doe (work) <jane@b.com>", "<jane@old.org>")
    other = key("John Smith <john@b.com>")
    _serve(monkeypatch, 200, [mine, mine, other])
    sr = collect(Pgp(), PgpInput(email="jane@b.com"))
    assert sr.summary == "2 public keys"
    assert [f.title for f in sr.findings] == ["Jane Doe", "jane@old.org"]


def test_no_profile_and_no_key_are_clean_results(monkeypatch):
    _serve(monkeypatch, 404, {})
    for tool, inp in (
        (Gravatar(), GravatarInput(email="a@b.com")),
        (Pgp(), PgpInput(email="a@b.com")),
    ):
        sr = collect(tool, inp)
        assert (sr.status, sr.findings) == ("ok", [])


def test_brokers_start_in_wave_1_only_when_the_user_gave_a_name(monkeypatch):
    ran = {}

    def fake_run(state, node_slots, *, per_tool_timeout_s):
        ran[wave] = {slot for _, slots in node_slots for slot in slots}
        return state

    monkeypatch.setattr(mod, "_run_concurrent", fake_run)
    late = {"broker_scan", "public_records", "fec", "state_registers", "websites"}
    for raw, where in (("email:a@b.com", 2), ("name:Jane Doe\nstate:NY", 1)):
        state = intake_node(ScanState(raw_input=raw))
        for wave in (1, 2):
            mod.wave_scan_node(state, wave)
            assert late.isdisjoint(ran[wave]) == (wave != where)


def test_a_pgp_name_is_a_weaker_lead_than_a_gravatar_name():
    def name(value, confidence):
        payload = {"element_type": "HUMAN_NAME", "value": value}
        return Finding(
            kind="footprint_element",
            dedup_key=value,
            title=value,
            confidence=confidence,
            payload=payload,
        )

    findings = [
        name("Fake Name", Confidence.POSSIBLE),
        name("Jane Doe", Confidence.CONFIRMED),
    ]
    assert resolve_name(ScanState(raw_input="x", findings=findings)) == "Jane Doe"


@pytest.mark.parametrize("links", [40, 90, 145, 200])
def test_a_source_row_longer_than_a_page_still_gives_a_pdf(
    tmp_path, monkeypatch, links
):
    from eidolon.report import write_report

    monkeypatch.setenv("RESULTS_OUTPUT_PATH", str(tmp_path))
    profile = {f"link {i}": f"Name {i}" for i in range(links)}
    found = Account(
        dedup_key="account:gravatar", title="Gravatar", payload={"profile": profile}
    )
    results = {"gravatar": SourceResult(name="gravatar", status="ok", summary="x")}
    state = ScanState(raw_input="x", run_id="r1", findings=[found], results=results)
    path = write_report(state).replace(".md", "_technical.txt")
    text = open(path).read()
    assert f"  - link {links - 1}: Name" in text and "  - Gravatar" not in text
    assert list(tmp_path.glob("*.pdf"))


def test_common_crawl_checks_no_guessed_profiles():
    from eidolon.core.registry import commoncrawl_input

    def account(url, confidence):
        return Account(dedup_key=url, url=url, confidence=confidence)

    guess = account("https://a.com/jane", Confidence.UNVERIFIED)
    own = account("https://b.com/jane", Confidence.CONFIRMED)
    state = ScanState(raw_input="x", findings=[guess, own])
    assert commoncrawl_input(state).targets == ["https://b.com/jane"]


@pytest.mark.parametrize(
    "names, chosen",
    [
        (["Jane Doe", "JANE A DOE"], "Jane Doe"),
        (["John Doe", "Test Key"], None),
        (["jane"], None),
    ],
)
def test_names_that_disagree_are_not_searched(names, chosen):
    findings = Pgp().to_findings(PgpOutput(names=names))
    assert resolve_name(ScanState(raw_input="x", findings=findings)) == chosen
