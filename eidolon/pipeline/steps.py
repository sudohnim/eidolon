"""The steps of a personal scan, in their order."""

import logging
from collections.abc import Callable

from eidolon.analysis.narrative import analysis_node
from eidolon.analysis.threat import mitre_node
from eidolon.core import progress, repository
from eidolon.core.state import ScanState
from eidolon.pipeline.classify import intake_node
from eidolon.pipeline.closing import closing_node
from eidolon.pipeline.decisions import decision_node, rejected
from eidolon.pipeline.earlier import carry_node
from eidolon.pipeline.matching import match_node
from eidolon.pipeline.orgs import org_node
from eidolon.pipeline.pictures import picture_node
from eidolon.pipeline.schedule import scan_node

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


def save_node(state: ScanState) -> ScanState:
    repository.save(state)
    return state


Step = Callable[[ScanState], ScanState]

#: (what a waiting client reads, the step); "" keeps the text of the step before
STEPS: tuple[tuple[str, Step], ...] = (
    ("", intake_node),
    ("search the sources", scan_node),
    ("", carry_node),
    ("", decision_node),
    ("compare the profile pictures", picture_node),
    ("", match_node),
    ("", org_node),
    ("", mitre_node),
    ("write the summary", analysis_node),
    ("", monitoring_node),
    ("", closing_node),
    ("", save_node),
)


def run_steps(state: ScanState) -> ScanState:
    for stage, step in STEPS:
        if stage:
            progress.stage(state.run_id, stage)
        state = step(state)
    return state
