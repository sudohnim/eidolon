"""The report of a scan, made from its state when a user asks for it."""

from __future__ import annotations

from eidolon.core.state import ScanState
from eidolon.core.streets import hider
from eidolon.report.builders import build_report_model
from eidolon.report.markdown import render_markdown
from eidolon.report.sections import Dossier

HIDDEN_INTRO = (
    "The leaked records are hidden. `eidolon status --full` shows them in a terminal, "
    "without the passwords."
)


def render(
    state: ScanState,
    credentials: bool = True,
) -> str:
    """The report as text. It masks the leaked passwords, and without
    ``credentials`` it has no leaked record at all."""
    model = build_report_model(state)
    if model.dossier and not credentials:
        model.dossier = Dossier(intro=HIDDEN_INTRO)
    return hider(state)(render_markdown(model))
