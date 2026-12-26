"""The report of a scan, made from its state when a user asks for it."""

from __future__ import annotations

from typing import Literal

from eidolon.core.state import ScanState
from eidolon.report.json import render_json
from eidolon.report.markdown import render_markdown, render_technical
from eidolon.report.model import ReportModel, build_report_model  # noqa: F401

__all__ = [
    "build_report_model",
    "dossier_lines",
    "render_markdown",
    "render_json",
    "render",
]


def dossier_lines(state: ScanState) -> list[str]:
    """The leaked-credentials dossier as markdown lines (the reveal surface).

    This is the gated path MCP ``reveal_credentials`` calls — the only caller
    of ``DossierRecord.display()`` outside the renderers. Returns [] when the
    scan surfaced no leaked credentials.
    """
    model = build_report_model(state)
    if model.dossier is None or not model.dossier.groups:
        return []
    n = sum(len(g.records) for g in model.dossier.groups)
    intro = (
        "_Actual records found in breach dumps for this exact mailbox — "
        f"{n} record(s) across {len(model.dossier.groups)} source(s). "
        "Passwords are shown exactly as they leaked._"
    )
    lines = ["---", "", "## Your Actual Leaked Data", "", intro, ""]
    for group in model.dossier.groups:
        lines += (
            [f"### {group.source}", ""]
            + [f"- {rec.display(reveal=True)}" for rec in group.records]
            + [""]
        )
    return lines


def render(state: ScanState, fmt: Literal["md", "technical"] = "md") -> str:
    """The report as text. It masks the leaked passwords."""
    model = build_report_model(state)
    return render_technical(model) if fmt == "technical" else render_markdown(model)
