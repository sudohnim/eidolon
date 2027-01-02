"""The report holds what the model holds."""

import re
import shutil

import pytest

from eidolon.core.findings import Provenance
from eidolon.core.request import ScanRequest
from eidolon.core.state import CorrelationRun, ScanState, SourceResult
from eidolon.mcp import page
from eidolon.report.sources import receivers
from eidolon.sources.registry import LABELS
from tests.invented import scan_person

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
            CorrelationRun(source="pgp", sent=False),
        ],
    )
    *rows, note = receivers(state)
    got = dict(row.split(": ") for row in rows)
    assert got.pop(LABELS["holehe"]).endswith("site09.test, and 2 more")
    assert got == {
        LABELS["hibp"]: "haveibeenpwned.com",
        LABELS["whoxy"]: "api.whoxy.com",
        LABELS["fec"]: "hosts not recorded",
        LABELS["github"]: "api.github.com, github.com",
    }
    assert "## Who Got the Data\n\n- " in page.status(state)
