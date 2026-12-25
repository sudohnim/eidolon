"""Run every source, each one as soon as its input is ready.

A source that hangs or raises gets a visible error result, and it stops only the
sources that need its results.
"""

from __future__ import annotations

import logging
import time
from concurrent.futures import FIRST_COMPLETED, Future, wait
from copy import deepcopy
from dataclasses import dataclass

from pydantic import BaseModel

from eidolon.core import progress
from eidolon.core.findings import Finding, merge_findings
from eidolon.core.registry import REGISTRY, SourceSpec
from eidolon.core.state import (
    CorrelationRun,
    InputClassification,
    ScanState,
    Selector,
    SourceResult,
)
from eidolon.pipeline.collect import _apply_selector_confidence
from eidolon.pipeline.correlate import new_pivots, pivot_selector
from eidolon.pipeline.decisions import decision_node
from eidolon.sources.base import collect
from eidolon.utils import daemon_future

logger = logging.getLogger(__name__)


@dataclass
class _Call:
    name: str
    limit_s: float
    deadline: float
    pivot: InputClassification | None = None


class _Schedule:
    def __init__(self, state: ScanState) -> None:
        self.state = state
        self.waiting = list(REGISTRY)
        self.running: dict[Future, _Call] = {}
        self.searched: set[str] = set()
        self.inputs: set[tuple[str, str]] = set()
        self.start = state
        self.leads: list[Selector] = []
        self.finished: list[tuple[_Call, SourceResult]] = []

    def _start(
        self, spec: SourceSpec, inp: BaseModel, pivot: InputClassification | None = None
    ) -> None:
        # two addresses can lead to the same username
        key = (spec.name, inp.model_dump_json())
        if key in self.inputs:
            return
        self.inputs.add(key)
        tool = spec.factory()
        limit = tool.limit_s()
        self.searched.add(tool._input_value(inp).lower())
        progress.started(self.state.run_id, spec.name)
        call = _Call(spec.name, limit, time.monotonic() + limit, pivot)
        self.running[daemon_future(collect, tool, inp)] = call

    def start_ready(self) -> None:
        kinds = {c.type for c in self.state.classifications}
        for spec in list(self.waiting):
            pending = {s.name for s in self.waiting}
            pending |= {c.name for c in self.running.values() if not c.pivot}
            if pending.intersection(spec.after) and spec.early_kind not in kinds:
                continue
            self.waiting.remove(spec)
            inp = spec.input_for(self.state) if spec.input_for else None
            if inp is not None:
                self._start(spec, inp)

    def start_pivots(self) -> None:
        # a result that the user rejected gives no lead
        pivots = new_pivots(decision_node(self.state), self.searched)
        if not pivots:
            return
        leads = [pivot_selector(pivot) for pivot in pivots]
        self.leads += leads
        selectors = [*self.state.selectors, *leads]
        self.state = self.state.model_copy(update={"selectors": selectors})
        for pivot in pivots:
            target = self.state.model_copy(
                update={"classifications": [pivot], "findings": []}
            )
            for spec in REGISTRY:
                if pivot.type in spec.input_kinds and spec.input_for:
                    inp = spec.input_for(target)
                    if inp is not None:
                        self._start(spec, inp, pivot)

    def wait(self) -> None:
        first = min(c.deadline for c in self.running.values())
        wait(
            self.running,
            timeout=max(0, first - time.monotonic()),
            return_when=FIRST_COMPLETED,
        )
        now = time.monotonic()
        for future, call in list(self.running.items()):
            if future.done() or call.deadline <= now:
                del self.running[future]
                progress.finished(self.state.run_id, call.name)
                self.finished.append((call, _outcome(future, call)))
                self.state = _apply(self.state, *self.finished[-1])

    def result(self) -> ScanState:
        """Apply all results again in a fixed order, not in the order of arrival."""
        order = [spec.name for spec in REGISTRY]

        def place(done: tuple[_Call, SourceResult]) -> tuple[str, str, int]:
            pivot = done[0].pivot
            kind, value = (pivot.type, pivot.value) if pivot else ("", "")
            return kind, value, order.index(done[0].name)

        leads = sorted(self.leads, key=lambda s: (s.kind, s.value))
        state = self.start.model_copy(
            update={"selectors": [*self.start.selectors, *leads]}
        )
        for call, result in sorted(self.finished, key=place):
            state = _apply(state, call, result)
        return state


def _apply(state: ScanState, call: _Call, result: SourceResult) -> ScanState:
    # the rules change the findings, and each result is applied two times
    copies: list[Finding] = deepcopy(result.findings)
    # cap before the merge, so that a guess cannot replace a proven result
    fresh, derived = _apply_selector_confidence(state, copies)
    result = result.model_copy(update={"findings": fresh})
    update: dict = {
        "findings": sorted(
            merge_findings(state.findings, fresh),
            key=lambda f: (f.kind, f.dedup_key),
        ),
        "selectors": [*state.selectors, *derived],
    }
    if call.pivot:
        run = CorrelationRun(
            pivot_type=call.pivot.type,
            value=call.pivot.value,
            source=call.name,
            status=result.status,
            summary=f"{len(result.findings)} findings",
        )
        update["correlation_runs"] = [*state.correlation_runs, run]
    else:
        update["results"] = {**state.results, call.name: result}
    return state.model_copy(update=update)


def _outcome(future: Future, call: _Call) -> SourceResult:
    try:
        result: SourceResult = future.result(timeout=0)
    except TimeoutError:
        detail = f"{call.name} timed out after {call.limit_s:g}s"
        result = SourceResult(name=call.name, status="error", detail=detail)
    except Exception as exc:
        detail = f"{call.name} raised: {type(exc).__name__}"
        result = SourceResult(name=call.name, status="error", detail=detail)
    level = logging.INFO if result.status == "ok" else logging.WARNING
    logger.log(level, "%s: %s", call.name, result.summary or result.detail or "ok")
    return result


def scan_node(state: ScanState) -> ScanState:
    schedule = _Schedule(state)
    while True:
        schedule.start_ready()
        schedule.start_pivots()
        if not schedule.running:
            return schedule.result()
        schedule.wait()
