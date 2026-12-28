"""One source that hangs or fails does not stop the scan."""

import os
import threading
import time

from pydantic import BaseModel

os.environ.setdefault("TEST_MODE", "true")

from eidolon.core.registry import SourceSpec  # noqa: E402
from eidolon.core.state import InputClassification, ScanState  # noqa: E402
from eidolon.pipeline import schedule as schedule  # noqa: E402
from eidolon.sources.base import Tool  # noqa: E402
from eidolon.sources.inputs import EmailInput  # noqa: E402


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
        classifications=[InputClassification(type="email", value="a@b.com")],
    )


class TestPerToolTimeout:
    def test_slow_tool_does_not_block_the_wave(self, monkeypatch):
        monkeypatch.setenv("TEST_MODE", "false")
        monkeypatch.setenv("PER_TOOL_TIMEOUT_S", "0.3")
        _WAKE.clear()
        monkeypatch.setattr(
            schedule,
            "REGISTRY",
            (SourceSpec(_SleeperTool, "sleeper", lambda s: _FakeInput()),),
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
            (SourceSpec(_QuickTool, "quick", lambda s: _FakeInput()),),
        )
        out = schedule.scan_node(_base_state())
        assert out.results["quick"].status == "ok"


class TestNodeRaiseIsVisible:
    def test_a_source_that_raises_gets_an_error(self, monkeypatch):
        def bad(tool, inp):
            raise RuntimeError("kaboom")

        monkeypatch.setattr(schedule, "collect", bad)
        spec = SourceSpec(_BoomTool, "hibp", lambda s: _FakeInput())
        monkeypatch.setattr(schedule, "REGISTRY", (spec,))
        out = schedule.scan_node(_base_state())
        assert set(out.results) == {"boomer"}
        assert out.results["boomer"].status == "error"

    def test_raising_tool_results_in_error_slot(self, monkeypatch, caplog):
        """The tool-level raise (pre-collect) still lands an error slot."""
        monkeypatch.setenv("TEST_MODE", "false")
        monkeypatch.setenv("PER_TOOL_TIMEOUT_S", "5")
        monkeypatch.setattr(
            schedule,
            "REGISTRY",
            (SourceSpec(_BoomTool, "boomer", lambda s: _FakeInput()),),
        )
        out = schedule.scan_node(_base_state())
        assert out.results["boomer"].status == "error"
        assert "kaboom" in (out.results["boomer"].detail or "")
        [line] = [r for r in caplog.records if r.name == schedule.logger.name]
        assert "kaboom" in line.getMessage()


class TestHttpToolTimeout:
    def test_slow_transport_surfaces_as_tool_error(self, monkeypatch):
        """A black-holed vendor raises inside the tool and the
        envelope reports status='error' instead of hanging indefinitely."""
        import httpx

        monkeypatch.setenv("TEST_MODE", "false")
        monkeypatch.setenv("HIBP_API_KEY", "test")

        def hang(self, request):
            raise httpx.ReadTimeout("read timeout after 30s")

        monkeypatch.setattr(httpx.HTTPTransport, "handle_request", hang)

        from eidolon.sources.base import collect
        from eidolon.sources.hibp import Hibp

        sr = collect(Hibp(), EmailInput(email="a@b.com"))
        assert sr.status == "error"
        assert sr.findings == []
        assert "timeout" in (sr.detail or "").lower()


def test_a_hung_register_does_not_lose_the_others(monkeypatch):
    from eidolon.sources import state_registers
    from eidolon.sources.inputs import NameInput
    from eidolon.sources.state_registers import RegisterEntry, StateRegisters

    monkeypatch.setenv("TEST_MODE", "false")
    monkeypatch.setenv("PER_TOOL_TIMEOUT_S", "2")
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
        StateRegisters,
        "State registers",
        lambda s: NameInput(name="Jane Doe", state="NY"),
    )
    monkeypatch.setattr(schedule, "REGISTRY", (spec,))
    out = schedule.scan_node(ScanState())
    release.set()
    result = out.results["state_registers"]
    labels = {r.label for r in state_registers.REGISTERS["ny"]}
    assert {f.register_name for f in out.findings} == labels - {hung.label}
    assert result.status == "ok" and f"{hung.label} failed" in result.detail


def test_the_order_of_arrival_changes_nothing(monkeypatch, tmp_path):
    from eidolon.core.request import ScanRequest
    from eidolon.pipeline.intake import intake

    monkeypatch.setenv("TEST_MODE", "true")
    monkeypatch.setenv("RESULTS_OUTPUT_PATH", str(tmp_path))
    request = ScanRequest(email="jane.doe@gmail.com", name="Jane Doe", state="NY")
    collect, runs = schedule.collect, []
    for slow_first in (True, False):

        def late(tool, inp, slow_first=slow_first):
            time.sleep(0.15 if (tool.name < "m") == slow_first else 0)
            return collect(tool, inp)

        monkeypatch.setattr(schedule, "collect", late)
        state = schedule.scan_node(intake(request))
        runs.append(
            [(f.dedup_key, f.confidence, f.selector, f.payload) for f in state.findings]
        )
    assert runs[0] == runs[1]
