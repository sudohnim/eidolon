"""The report holds what the model holds."""

import re
import shutil

import pytest

from eidolon.app.runner import scan_person
from eidolon.core.findings import Provenance
from eidolon.core.request import ScanRequest
from eidolon.core.state import CorrelationRun, ScanState, SourceResult
from eidolon.report import (
    build_report_model,
    render_markdown,
)
from eidolon.report.sections import ReportModel
from eidolon.sources.registry import LABELS

REQUEST = ScanRequest(email="test@example.com", name="John Doe", state="CA")


@pytest.fixture(scope="module")
def scan_state(tmp_path_factory):
    """One fixture-scan state shared by the whole module (the graph is slow)."""
    out = tmp_path_factory.mktemp("reports")
    env = pytest.MonkeyPatch()
    env.setenv("RESULTS_OUTPUT_PATH", str(out))
    try:
        yield scan_person(REQUEST)
    finally:
        env.undo()
        shutil.rmtree(out, ignore_errors=True)


def _normalize(text: str) -> str:
    """Erase run-varying header/path bits so renders are comparable."""
    text = re.sub(r"\d{4}-\d{2}-\d{2}", "DATE", text)
    text = re.sub(r"run [0-9a-f]{8}", "run RUNID", text)
    text = re.sub(r"`[^`]*\.json`", "JSONPATH", text)
    return text


def _md_h2_titles(md: str) -> list[str]:
    return [ln[3:].strip() for ln in md.splitlines() if ln.startswith("## ")]


class TestRenderers:
    def test_a_section_without_content_has_no_title(self, scan_state):
        model = build_report_model(scan_state)
        assert "In Short" in _md_h2_titles(render_markdown(model))

        empty = ReportModel()
        assert _md_h2_titles(render_markdown(empty)) == []

    def test_dossier_reveal_is_the_only_plaintext_path(self, scan_state):
        """The dossier records carry the plaintext via display() - the reveal
        path - while every serialization of the model keeps it masked."""
        model = build_report_model(scan_state)
        assert model.dossier is not None
        # default display() masks; only the reveal surface exposes plaintext
        masked = "\n".join(
            rec.display() for g in model.dossier.groups for rec in g.records
        )
        assert "hunter2" not in masked
        assert "password: ********" in masked
        revealed = "\n".join(
            rec.display(reveal=True) for g in model.dossier.groups for rec in g.records
        )
        assert "password: hunter2" in revealed
        assert "hunter2" not in model.model_dump_json()


class TestFixtureContentPinning:
    """The report shows the values of the fixtures."""

    def test_breaches_accounts_actions(self, scan_state):
        model = build_report_model(scan_state)
        md = render_markdown(model)

        # breaches: the fixture's three, in the breach-history section
        block = md.split("## Data Breaches", 1)[-1].split("---", 1)[0]
        block = re.split(
            "### (?:Other|Accounts|Website|Company|Possible|Public|Profiles)", block
        )[0]
        names = {
            ln.strip("- ").split(" (")[0]
            for ln in block.splitlines()
            if ln.startswith("- ")
        }
        assert names == {"LinkedIn", "Adobe", "Dropbox"}

        # accounts: the confirmed accounts, from the findings only
        block = md.split("### Accounts Found", 1)[-1].split("###", 1)[0]
        accounts = set(block.strip().removeprefix("- ").split(", "))
        assert accounts == {
            "Adobe",
            "Duolingo",
            "GitHub",
            "Gravatar",
            "Spotify",
            "Twitter",
        }

        # each leak is in the report one time, with its fix
        leaks = [x for x in scan_state.leaks if x.status == "open"]
        fixes = [x.fix.title for x in leaks]
        assert len(fixes) > 10
        for x in leaks:
            assert (
                md.count(
                    ". ".join(
                        filter(None, [f"- {x.leak}", x.harm, f"Fix: {x.fix.title}"])
                    )
                )
                == 1
            )
        assert f"The first thing to do: {fixes[0]}." in md

        # the follow-up check surfaces with its pivot value + count
        assert "testuser" in md

    def test_the_dossier_is_masked(self, scan_state):
        model = build_report_model(scan_state)
        md = render_markdown(model)
        # the dossier section renders, but masked - no plaintext to disk/stdout
        assert "## Your Actual Leaked Data" in md
        assert "hunter2" not in md
        assert "password: ********" in md
        assert "hash: ******** (MD5)" in md
        assert "5f4dcc3b5aa765d61d8327deb882cf99" not in md
        # plaintext is reachable only through the gated reveal surface
        from eidolon.report import dossier_lines

        revealed = "\n".join(dossier_lines(scan_state))
        assert "password: hunter2" in revealed
        assert "hash: 5f4dcc3b5aa765d61d8327deb882cf99 (MD5)" in revealed


class TestModelBehaviour:
    def test_skipped_source_renders_not_checked_never_zero_found(self):
        """The honesty gate: a skipped source has its reason, and it
        never reads as a count."""
        state = ScanState(
            results={
                "hibp": SourceResult(
                    name="hibp",
                    status="skipped",
                    findings=[],
                    detail="not checked - set HIBP_API_KEY",
                )
            },
        )
        model = build_report_model(state)
        assert model.receivers == []
        md = render_markdown(model)
        assert "not checked - set HIBP_API_KEY" in md
        assert "HIBP:** 0" not in md

    def test_model_is_deterministic_for_same_state(self, scan_state):
        a = build_report_model(scan_state)
        b = build_report_model(scan_state)
        assert render_markdown(a) == render_markdown(b)


def test_the_report_names_each_host_that_got_data():
    def ran(status="ok", host="", **more):
        proof = Provenance(source="x", source_host=host) if host else None
        return SourceResult(name="x", status=status, evidence=proof, **more)

    refused = ran("skipped", "api.whoxy.com", locked_keys={"WHOXY_API_KEY": "rejected"})
    state = ScanState(
        results={
            "whoxy": refused,
            "hibp": ran(host="haveibeenpwned.com"),
            "pgp": ran("skipped", "keyserver.ubuntu.com"),
            "phone": ran(host="offline"),
            # it ran out of time, after it got the data
            "fec": ran("error"),
            "holehe": ran(host=", ".join(f"site{i:02}.test" for i in range(12))),
        },
        correlation_runs=[
            CorrelationRun(source="github", source_host="api.github.com"),
            CorrelationRun(source="github", source_host="github.com"),
            CorrelationRun(source="sec", sent=False),
        ],
    )
    *rows, note = build_report_model(state).receivers
    got = dict(row.split(": ") for row in rows)
    assert got.pop(LABELS["holehe"]).endswith("site09.test, and 2 more")
    assert got == {
        LABELS["hibp"]: "haveibeenpwned.com",
        LABELS["whoxy"]: "api.whoxy.com",
        LABELS["fec"]: "hosts not recorded",
        LABELS["github"]: "api.github.com, github.com",
    }
    assert "## Who Got Your Data" in render_markdown(build_report_model(state))
