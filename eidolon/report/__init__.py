"""The report of a scan, made from its state when a user asks for it."""

from __future__ import annotations

from typing import Literal

from eidolon.core.state import ScanState
from eidolon.report.builders import build_report_model
from eidolon.report.markdown import render_markdown, render_technical
from eidolon.report.sections import Dossier
from eidolon.utils import counted

HIDDEN_INTRO = (
    "The leaked records are hidden. The tool reveal_credentials shows them, if the "
    "user asks for it."
)


def dossier_lines(state: ScanState) -> list[str]:
    """The leaked-credentials dossier as markdown lines (the reveal surface).

    This is the gated path MCP ``reveal_credentials`` calls - the only caller
    of ``DossierRecord.display()`` outside the renderers. Returns [] when the
    scan surfaced no leaked credentials.
    """
    model = build_report_model(state)
    if model.dossier is None or not model.dossier.groups:
        return []
    records = counted(sum(len(g.records) for g in model.dossier.groups), "record")
    sources = counted(len(model.dossier.groups), "source")
    intro = (
        "_Actual records found in breach dumps for this exact mailbox - "
        f"{records} across {sources}._"
    )
    lines = ["---", "", "## Your Actual Leaked Data", "", intro, ""]
    for group in model.dossier.groups:
        lines += (
            [f"### {group.source}", ""]
            + [f"- {rec.display(reveal=True)}" for rec in group.records]
            + [""]
        )
    return lines


def render(
    state: ScanState,
    fmt: Literal["md", "technical"] = "md",
    credentials: bool = True,
) -> str:
    """The report as text. It masks the leaked passwords, and without
    ``credentials`` it has no leaked record at all."""
    model = build_report_model(state)
    if model.dossier and not credentials:
        model.dossier = Dossier(intro=HIDDEN_INTRO)
    return render_technical(model) if fmt == "technical" else render_markdown(model)
