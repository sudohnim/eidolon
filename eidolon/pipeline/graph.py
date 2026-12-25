"""LangGraph pipeline assembly."""

import logging
from collections.abc import Callable
from functools import partial

from langgraph.graph import END, StateGraph
from langgraph.graph.state import CompiledStateGraph

from eidolon.analysis.narrative import analysis_node
from eidolon.analysis.threat import mitre_node
from eidolon.core import progress
from eidolon.core.registry import waves
from eidolon.core.state import ScanState
from eidolon.pipeline.classify import intake_node
from eidolon.pipeline.collect import wave_scan_node
from eidolon.pipeline.correlate import (
    correlation_execute_node,
    correlation_planner_node,
)
from eidolon.pipeline.decisions import decision_node, rejected
from eidolon.pipeline.earlier import carry_node
from eidolon.pipeline.employers import employer_node
from eidolon.pipeline.matching import match_node
from eidolon.pipeline.orgs import org_node
from eidolon.pipeline.pictures import picture_node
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


def _wave(wave: int, state: ScanState) -> ScanState:
    progress.stage(state.run_id, f"search the sources, part {wave} of {len(waves())}")
    return wave_scan_node(state, wave)


def build_graph() -> CompiledStateGraph:
    """Build the scan pipeline graph from the source registry."""
    builder = StateGraph(ScanState)

    # Entry
    builder.add_node("intake", intake_node)
    builder.set_entry_point("intake")

    # Wave scans (waves derived from REGISTRY)
    for w in waves():
        builder.add_node(f"wave_{w}", partial(_wave, w))

    # Chain waves sequentially
    wave_list = waves()
    for i, w in enumerate(wave_list):
        src = "intake" if i == 0 else f"wave_{wave_list[i - 1]}"
        builder.add_edge(src, f"wave_{w}")

    # Post-wave: MITRE
    builder.add_node("mitre", mitre_node)
    builder.add_node("decisions", decision_node)
    builder.add_node("carry", carry_node)
    builder.add_edge(f"wave_{wave_list[-1]}", "carry")
    builder.add_edge("carry", "decisions")
    builder.add_edge("decisions", "mitre")

    # Correlation
    builder.add_node(
        "correlation_plan",
        partial(_staged, "plan more searches", correlation_planner_node),
    )
    builder.add_node(
        "correlation_execute",
        partial(_staged, "follow new leads", correlation_execute_node),
    )
    builder.add_edge("mitre", "correlation_plan")
    builder.add_edge("correlation_plan", "correlation_execute")

    # Analysis
    builder.add_node("analysis", partial(_staged, "write the summary", analysis_node))
    builder.add_node("orgs", org_node)
    builder.add_node(
        "pictures", partial(_staged, "compare the profile pictures", picture_node)
    )
    # the correlation can find a rejected result again
    builder.add_node("decisions_again", decision_node)
    builder.add_edge("correlation_execute", "decisions_again")
    # a picture or an employer passes on the level that the facts give
    builder.add_node("matching", match_node)
    builder.add_edge("decisions_again", "matching")
    builder.add_edge("matching", "pictures")
    builder.add_node("employers", employer_node)
    builder.add_edge("pictures", "employers")
    builder.add_node("matching_again", match_node)
    builder.add_edge("employers", "matching_again")
    builder.add_edge("matching_again", "orgs")
    builder.add_edge("orgs", "analysis")

    # Report
    builder.add_node("monitoring", monitoring_node)
    builder.add_edge("analysis", "monitoring")
    builder.add_node("report", report_node)
    builder.add_edge("monitoring", "report")
    builder.add_edge("report", END)

    return builder.compile()
