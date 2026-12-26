"""LangGraph pipeline assembly."""

import logging
from collections.abc import Callable
from functools import partial
from typing import Any

from langgraph.graph import END, StateGraph
from langgraph.graph.state import CompiledStateGraph

from eidolon.analysis.narrative import analysis_node
from eidolon.analysis.threat import mitre_node
from eidolon.core import progress
from eidolon.core.state import ScanState
from eidolon.pipeline.classify import intake_node
from eidolon.pipeline.closing import closing_node
from eidolon.pipeline.decisions import decision_node, rejected
from eidolon.pipeline.earlier import carry_node
from eidolon.pipeline.matching import match_node
from eidolon.pipeline.orgs import org_node
from eidolon.pipeline.pictures import picture_node
from eidolon.pipeline.schedule import scan_node
from eidolon.report import write_report

logger = logging.getLogger(__name__)


def monitoring_node(state: ScanState) -> ScanState:
    """Diff this scan against the previous scan of the same target (#4).

    Runs immediately before the report so the temporal stamps land in both the
    rendered report and the persisted state — the next scan reads them back.
    """
    from eidolon.core.monitoring import apply_temporal, previous_findings

    identifier = next((c.value for c in state.classifications), "")
    prior = previous_findings(identifier, exclude_run_id=state.run_id)
    prior = [f for f in prior if not rejected(state, f)]
    runs = state.results.values()
    unfinished = {r.name for r in runs if r.status != "ok" or r.detail}
    finished = {r.name for r in runs} - unfinished
    diff = apply_temporal(prior, list(state.findings), finished=finished)
    if diff.compared:
        logger.info(
            "monitoring: %d new, %d resolved, %d unchanged",
            len(diff.new_findings),
            len(diff.resolved_findings),
            diff.unchanged_count,
        )
    return state.model_copy(update={"diff": diff})


def report_node(state: ScanState) -> ScanState:
    """Write the final report artifact."""
    return state.model_copy(update={"report_path": write_report(state)})


def _staged(
    stage: str, node: Callable[[ScanState], ScanState], state: ScanState
) -> ScanState:
    """Run a slow node, and tell a waiting client what it does."""
    progress.stage(state.run_id, stage)
    return node(state)


def build_graph() -> CompiledStateGraph:
    """Build the scan pipeline graph."""
    steps: list[tuple[str, Any]] = [
        ("intake", intake_node),
        ("scan", partial(_staged, "search the sources", scan_node)),
        ("carry", carry_node),
        ("decisions", decision_node),
        ("pictures", partial(_staged, "compare the profile pictures", picture_node)),
        ("matching", match_node),
        ("orgs", org_node),
        ("mitre", mitre_node),
        ("analysis", partial(_staged, "write the summary", analysis_node)),
        ("monitoring", monitoring_node),
        ("closing", closing_node),
        ("report", report_node),
    ]
    builder = StateGraph(ScanState)
    for name, node in steps:
        builder.add_node(name, node)
    names = [name for name, _ in steps]
    builder.set_entry_point(names[0])
    for name, following in zip(names, [*names[1:], END]):
        builder.add_edge(name, following)
    return builder.compile()
