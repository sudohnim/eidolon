"""PDF section builders (REFACTOR.6) — one function per report section.

``pdf.py`` is the thin orchestrator (doc setup, page breaks); ``pdf_layout``
holds the shared styles/factories; the response-focused sections (actions,
remediation, coverage) live in ``pdf_sections_actions`` and are re-exported
here so the orchestrator keeps one import surface. Each section function
returns a plain list of reportlab flowables. Nothing here invents or drops
content — every string comes from the model; the renderer-parity test pins
that.
"""

from __future__ import annotations

import logging
from xml.sax.saxutils import escape

from eidolon.report.pdf_layout import (
    _BAND,
    _FONT_BOLD,
    _FONT_MEDIUM,
    _LOGO_PATH,
    _RED,
    PdfLayout,
    _keep,
    _register_fonts,
    _rich,
    _risk_colour,
    build_layout,
)
from eidolon.report.pdf_sections_actions import (
    actions,
    changes,
    footer,
    remediation,
)
from eidolon.report.sections import KnownGroup, ReportModel

logger = logging.getLogger(__name__)

__all__ = [
    "PdfLayout",
    "build_layout",
    "_register_fonts",
    "header_band",
    "risk_banner",
    "locked_sources",
    "internet_knows",
    "leaked_dossier",
    "top_risks",
    "threat",
    "training_pile",
    "actions",
    "remediation",
    "changes",
    "footer",
]


# ── Per-section flowable builders (each returns a plain list) ─────────────────


def header_band(model: ReportModel, L: PdfLayout) -> list:
    """Logo beside the title, on a gentle tinted panel."""
    from reportlab.platypus import Image, Paragraph, Table, TableStyle

    h = model.header
    title_cell = [
        Paragraph(escape(h.title), L.S["h1"]),
        Paragraph(
            f"About <b>{escape(h.target)}</b> &nbsp;·&nbsp; {escape(h.generated)}",
            L.S["meta"],
        ),
    ]
    logo_cell: object = ""
    if _LOGO_PATH.exists():
        try:
            logo = Image(str(_LOGO_PATH), width=22 * L.mm, height=22 * L.mm)
            logo.hAlign = "CENTER"
            logo_cell = logo
        except Exception as exc:  # pragma: no cover - defensive
            logger.warning("logo unavailable: %s", exc)
            logo_cell = ""

    header = Table([[logo_cell, title_cell]], colWidths=[26 * L.mm, L.W - 26 * L.mm])
    header.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), L.color.Color(*_BAND)),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                ("TOPPADDING", (0, 0), (-1, -1), 12),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 12),
                ("ROUNDEDCORNERS", [6, 6, 6, 6]),
            ]
        )
    )
    return [header, L.space(5)]


def risk_banner(model: ReportModel, L: PdfLayout) -> list:
    """The top-of-page risk score strip."""
    from reportlab.lib.enums import TA_CENTER
    from reportlab.platypus import Paragraph, Table, TableStyle

    h = model.header
    if h.risk_score is None:
        return []
    risk_lvl = h.risk_level or "LOW"
    risk_col = L.color.Color(*_risk_colour(risk_lvl))

    banner = Table(
        [
            [
                Paragraph(
                    "RISK SCORE",
                    L.style(
                        "rs_label",
                        fontName=_FONT_MEDIUM,
                        fontSize=8,
                        leading=11,
                        textColor=L.color.white,
                        alignment=TA_CENTER,
                    ),
                ),
                Paragraph(
                    f"{h.risk_score}/100",
                    L.style(
                        "rs_score",
                        fontName=_FONT_BOLD,
                        fontSize=22,
                        leading=26,
                        textColor=L.color.white,
                        alignment=TA_CENTER,
                    ),
                ),
                Paragraph(
                    _rich(risk_lvl),
                    L.style(
                        "rs_level",
                        fontName=_FONT_MEDIUM,
                        fontSize=14,
                        leading=18,
                        textColor=L.color.white,
                        alignment=TA_CENTER,
                    ),
                ),
            ]
        ],
        colWidths=[L.W * 0.25, L.W * 0.35, L.W * 0.40],
    )
    banner.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), risk_col),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("TOPPADDING", (0, 0), (-1, -1), 12),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 12),
                ("ROUNDEDCORNERS", [8, 8, 8, 8]),
            ]
        )
    )
    story = [banner]
    if h.score_basis:
        text = _rich(f"Why this score: {h.score_basis}.")
        story += [L.space(2), Paragraph(text, L.S["meta"])]
    if h.score_warning:
        text = _rich(h.score_warning)
        story += [L.space(2), Paragraph(f"<b>{text}</b>", L.S["meta"])]
    return [*story, L.space(5)]


def locked_sources(model: ReportModel, L: PdfLayout) -> list:
    """The red box of sources that need a subscription or a key."""
    from reportlab.platypus import Paragraph, Table, TableStyle

    if not model.locked:
        return []
    white = L.style("locked", leading=15, spaceAfter=4, textColor=L.color.white)
    cell = [Paragraph(f"<b>{_rich(model.locked.intro)}</b>", white)] + [
        Paragraph(f"<b>{_rich(row.label)}:</b> {_rich(row.summary, (1, 1, 1))}", white)
        for row in model.locked.rows
    ]
    box = Table([[cell]], colWidths=[L.W])
    box.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), L.color.Color(*_RED)),
                ("LEFTPADDING", (0, 0), (-1, -1), 12),
                ("RIGHTPADDING", (0, 0), (-1, -1), 12),
                ("TOPPADDING", (0, 0), (-1, -1), 10),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
                ("ROUNDEDCORNERS", [8, 8, 8, 8]),
            ]
        )
    )
    return [L.h2(model.locked.title), box, L.space(5)]


def in_short(model: ReportModel, L: PdfLayout) -> list:
    if not model.summary_narrative:
        return []
    return [L.h2("In Short"), L.body(model.summary_narrative), L.space(5)]


def _groups(title: str, groups: list[KnownGroup], L: PdfLayout) -> list:
    if not groups:
        return []
    story = [L.h2(title)]
    for group in groups:
        story.append(L.h3(group.title))
        story += [L.bullet(item) for item in group.items]
        story.append(L.space(2))
    return story


def internet_knows(model: ReportModel, L: PdfLayout) -> list:
    return _groups(model.known_title, model.known_groups, L)


def closing(model: ReportModel, L: PdfLayout) -> list:
    return _groups("How to Close the Leaks", model.closing, L)


def next_scan(model: ReportModel, L: PdfLayout) -> list:
    return _groups("Make the Next Scan Better", model.next_scan, L)


def unanswered(model: ReportModel, L: PdfLayout) -> list:
    if not model.unanswered:
        return []
    items = [L.bullet(item) for item in model.unanswered]
    return [L.h2("What We Could Not Check"), *items]


def leaked_dossier(model: ReportModel, L: PdfLayout) -> list:
    """The leaked-credentials dossier, grouped by source breach."""
    if not (model.dossier and model.dossier.groups):
        return []
    story = [
        L.hr(),
        L.h2("Your Actual Leaked Data"),
        L.body(model.dossier.intro),
        L.space(2),
    ]
    for dgroup in model.dossier.groups:
        block = [L.h3(dgroup.source)] + [
            L.bullet(rec.display()) for rec in dgroup.records
        ]
        block.append(L.space(2))
        story += _keep(block)
    return story


def top_risks(model: ReportModel, L: PdfLayout) -> list:
    if not model.top_risks:
        return []
    story = [L.hr(), L.h2("Top Risks")]
    for risk_item in model.top_risks:
        story.append(L.bullet(risk_item, _RED))
    story.append(L.space(2))
    return story


def threat(model: ReportModel, L: PdfLayout) -> list:
    """Threat model (MITRE ATT&CK)."""
    if not (model.threat and model.threat.techniques):
        return []
    story = [
        L.hr(),
        L.h2("What Someone Could Do With This"),
        L.body(model.threat.intro),
        L.space(2),
    ]
    for tech in model.threat.techniques:
        head = (
            f"{tech.headline} ({tech.severity.lower()})"
            if tech.severity
            else tech.headline
        )
        block = [L.h3(head)]
        if tech.what_it_is:
            block.append(L.body(f"**What this means:** {tech.what_it_is}"))
        if tech.why_this_finding:
            block.append(L.body(f"**Why it applies to you:** {tech.why_this_finding}"))
        if tech.evidence:
            block.append(L.body(f"**Based on:** {'; '.join(tech.evidence)}"))
        block.append(L.space(2))
        story += _keep(block)
    return story


def training_pile(model: ReportModel, L: PdfLayout) -> list:
    """AI training pile section + opt-out steps."""
    if not (model.training_pile and model.training_pile.properties):
        return []
    tp = model.training_pile
    story = [
        L.hr(),
        L.h2("Your Content in the AI Training Pile"),
        L.body(tp.intro),
        L.space(2),
    ]
    block = [L.h3(tp.headline)]
    for prop in tp.properties:
        line = f"**{prop.target}** — {prop.capture_count} saved page(s)"
        if prop.sample_url:
            line += f" (e.g. {prop.sample_url})"
        block.append(L.bullet(line))
    block.append(L.space(2))
    story += _keep(block)
    opt_out = [
        L.h3(tp.opt_out_title),
        L.bullet(tp.opt_out_steps[0]) if tp.opt_out_steps else L.space(0),
    ]
    for step in tp.opt_out_steps[1:]:
        opt_out.append(L.bullet(step))
    opt_out.append(L.body(tp.opt_out_note))
    opt_out.append(L.space(2))
    story += _keep(opt_out)
    return story
