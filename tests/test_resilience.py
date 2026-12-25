"""RESILIENCE — partial-failure isolation.

RESILIENCE.1: a wedged tool must not stall the whole wave; its slot holds a
visible timeout error.
RESILIENCE.2: a node that raises writes an error result into its slots — the
result renders as failed, never as absent.
RESILIENCE.3: a slow transport surfaces as a tool timeout (status="error"), not
an indefinite hang.
"""

import os
import threading
import time

import pytest
from pydantic import BaseModel

os.environ.setdefault("TEST_MODE", "true")

from eidolon.core.registry import SourceSpec  # noqa: E402
from eidolon.core.state import InputClassification, ScanState  # noqa: E402
from eidolon.pipeline import schedule as schedule  # noqa: E402
from eidolon.sources.base import Tool  # noqa: E402


class _FakeInput(BaseModel):
    value: str = "a@b.com"


class _FakeOutput(BaseModel):
    ok: bool = True


#: lets a sleeping fake tool out of its block so pool threads drain fast
_WAKE = threading.Event()


class _SleeperTool(Tool[_FakeInput, _FakeOutput]):
    """A tool whose run blocks until the test releases it (a hung vendor)."""

    name = "sleeper"
    input_schema = _FakeInput
    output_schema = _FakeOutput

    def _run(self, inp, log):  # type: ignore[override]
        _WAKE.wait(timeout=60)  # blocks far past the wave's per-tool cap
        return _FakeOutput()

    def run(self, inp: _FakeInput) -> _FakeOutput:  # type: ignore[override]
        # real path: never touch fixtures, exercise _run for real
        return self._run(inp, None)


class _BoomTool(Tool[_FakeInput, _FakeOutput]):
    """A tool whose run always raises (the rare pre-collect failure path)."""

    name = "boomer"
    input_schema = _FakeInput
    output_schema = _FakeOutput

    def _run(self, inp, log):  # type: ignore[override]
        raise RuntimeError("kaboom")

    def run(self, inp: _FakeInput) -> _FakeOutput:  # type: ignore[override]
        return self._run(inp, None)


def _base_state() -> ScanState:
    return ScanState(
        raw_input="a@b.com",
        classifications=[
            InputClassification(type="email", value="a@b.com", raw="a@b.com")
        ],
    )


class TestPerToolTimeout:
    def test_slow_tool_does_not_block_the_wave(self, monkeypatch):
        monkeypatch.setenv("TEST_MODE", "false")
        monkeypatch.setenv("PER_TOOL_TIMEOUT_S", "0.3")
        _WAKE.clear()
        monkeypatch.setattr(
            schedule,
            "REGISTRY",
            (SourceSpec("sleeper", _SleeperTool, ("email",), lambda s: _FakeInput()),),
        )

        t0 = time.monotonic()
        out = schedule.scan_node(_base_state())
        elapsed = time.monotonic() - t0
        _WAKE.set()  # release the orphan so the worker thread drains

        # the wave returned long before the 60s sleep ended
        assert elapsed < 2.0, f"wave blocked for {elapsed:.1f}s"
        # the slow tool's slot holds a visible error, not a silent hole
        assert out.results["sleeper"].status == "error"
        assert "timed out" in (out.results["sleeper"].detail or "").lower()
        coverage = {c.name: c.status for c in out.coverage()}
        assert coverage["sleeper"] == "error"

    def test_fast_tool_returns_ok_within_its_wave(self, monkeypatch):
        monkeypatch.setenv("TEST_MODE", "false")
        monkeypatch.setenv("PER_TOOL_TIMEOUT_S", "5")
        _WAKE.set()

        class _QuickTool(_SleeperTool):
            name = "quick"

            def _run(self, inp, log):  # type: ignore[override]
                return _FakeOutput()

        monkeypatch.setattr(
            schedule,
            "REGISTRY",
            (SourceSpec("quick", _QuickTool, ("email",), lambda s: _FakeInput()),),
        )
        out = schedule.scan_node(_base_state())
        assert out.results["quick"].status == "ok"


class TestNodeRaiseIsVisible:
    def test_a_source_that_raises_gets_an_error(self, monkeypatch):
        def bad(tool, inp):
            raise RuntimeError("kaboom")

        monkeypatch.setattr(schedule, "collect", bad)
        spec = SourceSpec("hibp", _BoomTool, ("email",), lambda s: _FakeInput())
        monkeypatch.setattr(schedule, "REGISTRY", (spec,))
        out = schedule.scan_node(_base_state())
        assert out.results["hibp"].status == "error"
        assert {c.name for c in out.coverage()} == {"hibp"}

    def test_raising_tool_results_in_error_slot(self, monkeypatch):
        """The tool-level raise (pre-collect) still lands an error slot."""
        monkeypatch.setenv("TEST_MODE", "false")
        monkeypatch.setenv("PER_TOOL_TIMEOUT_S", "5")
        monkeypatch.setattr(
            schedule,
            "REGISTRY",
            (SourceSpec("boomer", _BoomTool, ("email",), lambda s: _FakeInput()),),
        )
        out = schedule.scan_node(_base_state())
        assert out.results["boomer"].status == "error"
        assert "kaboom" in (out.results["boomer"].detail or "")


class TestHttpToolTimeout:
    def test_slow_transport_surfaces_as_tool_error(self, monkeypatch):
        """RESILIENCE.3 — a black-holed vendor raises inside the tool and the
        envelope reports status='error' instead of hanging indefinitely."""
        import httpx as real_httpx

        monkeypatch.setenv("TEST_MODE", "false")
        monkeypatch.setenv("HIBP_API_KEY", "test")

        from eidolon.sources import _http as http_mod

        class _FakeClient:
            def __init__(self, **kwargs):  # noqa: ANN001 - constructor stub
                pass

            def __enter__(self):
                return self

            def __exit__(self, *a):  # type: ignore[no-untyped-def]
                return None

            def get(self, *a, **k):  # type: ignore[no-untyped-def]
                raise real_httpx.TimeoutException("read timeout after 30s")

        class _Stub:
            Timeout = real_httpx.Timeout
            Client = _FakeClient  # type: ignore[assignment]
            AsyncClient = _FakeClient  # type: ignore[assignment]
            # client() builds a (real) transport before handing it to Client;
            # the stub Client ignores it and raises on .get().
            HTTPTransport = real_httpx.HTTPTransport
            AsyncHTTPTransport = real_httpx.AsyncHTTPTransport

        monkeypatch.setattr(http_mod, "httpx", _Stub())

        from eidolon.sources.base import collect
        from eidolon.sources.hibp import Hibp, HibpInput

        sr = collect(Hibp(), HibpInput(value="a@b.com"))
        assert sr.status == "error"
        assert sr.findings == []
        assert "timeout" in (sr.detail or "").lower()


def test_a_hung_register_does_not_lose_the_others(monkeypatch):
    from eidolon.sources import state_registers
    from eidolon.sources.state_registers import RegisterEntry, StateRegisters

    monkeypatch.setenv("TEST_MODE", "false")
    monkeypatch.setenv("PER_TOOL_TIMEOUT_S", "0.5")
    hung = state_registers.REGISTERS["ny"][0]
    release = threading.Event()

    def read(register, inp):
        if register is hung:
            release.wait(10)
        entry = RegisterEntry(register_name=register.label, person="Jane Doe")
        return [entry], False

    monkeypatch.setattr(state_registers, "_read", read)
    monkeypatch.setattr(state_registers, "_providers", lambda inp: ([], False))
    spec = SourceSpec(
        "state_registers",
        StateRegisters,
        ("name",),
        lambda s: StateRegisters.input_schema(name="Jane Doe", state="NY"),
    )
    monkeypatch.setattr(schedule, "REGISTRY", (spec,))
    out = schedule.scan_node(ScanState(raw_input="x"))
    release.set()
    result = out.results["state_registers"]
    labels = {r.label for r in state_registers.REGISTERS["ny"]}
    assert {f.register_name for f in out.findings} == labels - {hung.label}
    assert result.status == "ok" and f"{hung.label} failed" in result.detail


def test_the_order_of_arrival_changes_nothing(monkeypatch, tmp_path):
    from eidolon.pipeline.classify import intake_node

    monkeypatch.setenv("TEST_MODE", "true")
    monkeypatch.setenv("RESULTS_OUTPUT_PATH", str(tmp_path))
    raw = "email:jane.doe@gmail.com\nname:Jane Doe\nstate:NY"
    collect, runs = schedule.collect, []
    for slow_first in (True, False):

        def late(tool, inp, slow_first=slow_first):
            time.sleep(0.15 if (tool.name < "m") == slow_first else 0)
            return collect(tool, inp)

        monkeypatch.setattr(schedule, "collect", late)
        state = schedule.scan_node(intake_node(ScanState(raw_input=raw)))
        runs.append(
            [(f.dedup_key, f.confidence, f.selector, f.payload) for f in state.findings]
        )
    assert runs[0] == runs[1]
