"""The steps of a personal scan, in their order."""

import logging
from collections.abc import Callable

from eidolon.analysis.summary import analysis_node
from eidolon.analysis.threat import mitre_node
from eidolon.core import progress, repository, subjects
from eidolon.core.monitoring import apply_temporal, previous_findings
from eidolon.core.state import ScanState
from eidolon.pipeline.closing import closing_node
from eidolon.pipeline.decisions import decision_node, rejected
from eidolon.pipeline.earlier import carry_node
from eidolon.pipeline.matching import match_node
from eidolon.pipeline.orgs import org_node
from eidolon.pipeline.pictures import picture_node
from eidolon.pipeline.schedule import scan_node

logger = logging.getLogger(__name__)


def monitoring_node(state: ScanState) -> ScanState:
    """Compare this scan with the last one of the same person or company."""
    try:
        old = subjects.last_scan(state)
    except Exception as exc:
        logger.warning("monitoring: no earlier scan - %s", type(exc).__name__)
        old = {}
    prior = [f for f in previous_findings(old) if not rejected(state, f)]
    runs = state.results.values()
    unfinished = {r.name for r in runs if r.status != "ok" or r.detail}
    finished = {r.name for r in runs} - unfinished
    diff = apply_temporal(
        prior,
        list(state.findings),
        finished=finished,
        not_searched=subjects.not_searched(old, state),
    )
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
    said = subjects.Subject(
        signs=sorted(subjects.signs(state)),
        actions=state.actions,
        scans={state.run_id: state.scanned_at},
    )
    with subjects.edit(state) as subject:
        subject.add(said)
    return state


Step = Callable[[ScanState], ScanState]

#: (what a waiting client reads, the step); "" keeps the text of the step before
STEPS: tuple[tuple[str, Step], ...] = (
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
