"""Scans of many targets at the same time."""

import os
import threading
import time

import pytest
from pydantic import BaseModel

os.environ.setdefault("TEST_MODE", "true")
os.environ.setdefault("HIBP_API_KEY", "test")
os.environ.setdefault("APIFY_API_TOKEN", "test")
os.environ.setdefault("APIFY_ACTOR_ID", "test")
os.environ["AI_PLATFORMS"] = "claude,chatgpt,gemini,grok"

import tempfile  # noqa: E402

from eidolon.core import batch  # noqa: E402
from eidolon.core import egress  # noqa: E402
from eidolon.core.registry import SourceSpec  # noqa: E402
from eidolon.core.request import ScanRequest  # noqa: E402
from eidolon.pipeline import schedule  # noqa: E402
from eidolon.sources.base import Tool  # noqa: E402

OUT = tempfile.mkdtemp(prefix="eidolon-batch-")
os.environ["RESULTS_OUTPUT_PATH"] = OUT


class _FakeInput(BaseModel):
    value: str = "a@b.com"


class _FakeOutput(BaseModel):
    ok: bool = True


class _PacedTool(Tool[_FakeInput, _FakeOutput]):
    """Records every call timestamp globally — used to prove cross-target pacing."""

    name = "paced"
    input_schema = _FakeInput
    output_schema = _FakeOutput
    timestamps: list[float] = []
    lock: threading.Lock = threading.Lock()

    @classmethod
    def _record(cls) -> None:
        with cls.lock:
            cls.timestamps.append(time.monotonic())

    def _run(self, inp, log):  # type: ignore[override]
        self._record()
        return _FakeOutput()

    def run(self, inp: _FakeInput) -> _FakeOutput:  # type: ignore[override]
        return self._run(inp, None)


def test_a_line_can_have_each_field_of_a_scan():
    line = (
        "name:John Smith; state:CA; zip:94110; org:a.com; org:b.com; "
        "not-mine:https://x.com/js; employer:Acme: Inc; past-place:Reno; "
        "birth-year:1990; username:jsmith; hide:address; from:jsmith"
    )
    assert batch.parse_target(line) == ScanRequest(
        name="John Smith",
        state="CA",
        zip_code="94110",
        orgs=["a.com", "b.com"],
        not_mine=["https://x.com/js"],
        employers=["Acme: Inc"],
        past_places=["Reno"],
        birth_year=1990,
        username="jsmith",
        hide=["address"],
        start_from=["jsmith"],
    )


@pytest.mark.parametrize(
    "line, error",
    [
        ("email:a@b.com;frobnicate:yes", "frobnicate: Extra inputs"),
        ("email:nobody", "email: invalid email"),
        ("name:John Smith", "a name alone also needs"),
        (";;;", "give an email"),
        ("jsmith", "jsmith: Extra inputs"),
    ],
)
def test_a_wrong_line_gives_an_error(line, error):
    with pytest.raises(ValueError, match=error):
        batch.parse_target(line)


class TestRunBatch:
    @pytest.fixture(autouse=True)
    def _tmp_output(self):
        os.environ["RESULTS_OUTPUT_PATH"] = OUT
        yield

    def test_three_targets_under_concurrency_2(self):
        from eidolon.core.repository import scan_path

        states = batch.run_batch(
            [
                ScanRequest(email="test@example.com"),
                ScanRequest(phone="+14155550100"),
                ScanRequest(name="John Smith", state="CA"),
            ],
            max_concurrency=2,
        )
        # 3 independent states, input order preserved
        assert len(states) == 3
        run_ids = [s.run_id for s in states]
        assert len(set(run_ids)) == 3, "targets must not share a run_id"

        # each target has its own report artifact
        for state in states:
            if not state.run_id:
                raise AssertionError("batch state missing run_id")
            assert scan_path(state.run_id), f"no file for {state.run_id}"

    def test_batch_rejects_bad_concurrency(self):
        with pytest.raises(ValueError):
            batch.run_batch([ScanRequest(email="a@b.com")], max_concurrency=0)

    def test_empty_targets(self):
        assert batch.run_batch([]) == []


class TestBatchPacingSharedAcrossTargets:
    """Two concurrent targets call a paced vendor no faster than
    min_interval_s as ONE stream (process-global pacing map)."""

    @pytest.fixture(autouse=True)
    def _paced_registry(self, monkeypatch):
        monkeypatch.setenv("EIDOLON_PACING_PACED", "0.4,0.0")
        _PacedTool.timestamps = []
        monkeypatch.setattr(
            schedule,
            "REGISTRY",
            (SourceSpec("paced", _PacedTool, ("email",), lambda s: _FakeInput()),),
        )
        monkeypatch.setenv("RESULTS_OUTPUT_PATH", OUT)
        yield
        # leave the pacing map clean for other tests
        egress._last_call_ts.clear()

    def test_cross_target_calls_are_spaced_together(self, monkeypatch):
        states = batch.run_batch(
            [ScanRequest(email=x) for x in ("a@b.com", "c@d.com")], max_concurrency=2
        )
        stamps = sorted(_PacedTool.timestamps)
        assert len(stamps) == 2, f"expected one call per target, got {stamps}"
        # both targets completed
        assert len(states) == 2
        assert all(s.results.get("paced") for s in states)
        # calls from DIFFERENT targets land in the same paced stream
        assert len(stamps) >= 2
        gaps = [b - a for a, b in zip(stamps, stamps[1:])]
        assert all(g >= 0.30 for g in gaps), f"cross-target pacing violated: {gaps}"
