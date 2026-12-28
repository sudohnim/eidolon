"""Markdown for a ReportModel.

All text comes from the model. It can hold text of a stranger, so each string goes
through ``report.sanitize`` first.
"""

from __future__ import annotations

from eidolon.report.sanitize import sanitize_inline, sanitize_text, sanitize_url
from eidolon.report.sections import KnownGroup, ReportModel
from eidolon.utils import counted

_t = sanitize_text  # paragraph slots (keep newlines)
_i = sanitize_inline  # single-line slots (titles, bullets, items)
_u = sanitize_url  # link targets


def render_markdown(model: ReportModel) -> str:
    parts = [
        _locked(model),
        _section("Top Risks", _bullets(model.top_risks)),
        _section("How to Close the Leaks", _groups(model.closing)),
        _section("What We Found", _groups(model.known_groups)),
        _dossier(model),
        _training_pile(model),
        _changes(model),
        _section("What We Could Not Check", _bullets(model.unanswered)),
        _section("Who Got Your Data", _bullets(model.receivers)),
        _section("Make the Next Scan Better", _groups(model.next_scan)),
    ]
    return "\n".join([*_header(model), *(line for part in parts for line in part)])


def _section(title: str, body: list[str]) -> list[str]:
    return ["---", "", f"## {title}", "", *body] if body else []


def _bullets(items: list[str]) -> list[str]:
    return [f"- {_i(item)}" for item in items] + [""] * bool(items)


def _groups(groups: list[KnownGroup]) -> list[str]:
    lines: list[str] = []
    for group in groups:
        lines += [f"### {_i(group.title)}", "", *_bullets(group.items)]
    return lines


def _header(model: ReportModel) -> list[str]:
    h = model.header
    lines = [f"# {_i(h.title)}", ""]
    if h.warning:
        lines += [f"**{_i(h.warning)}**", ""]
    lines += [f"**About:** {_i(h.target)}  ", f"**Date:** {_i(h.generated)}", ""]
    if h.progress:
        lines += [f"**Progress:** {_i(h.progress)}", ""]
    if h.no_answer:
        lines += [f"**{_i(h.no_answer)}**", ""]
    if model.summary:
        lines += ["## In Short", "", _t(model.summary), ""]
    return lines


def _locked(model: ReportModel) -> list[str]:
    if not (locked := model.locked):
        return []
    rows = [f"- **{_i(row.label)}:** {_i(row.summary)}" for row in locked.rows]
    return _section(_i(locked.title), [f"> **{_i(locked.intro)}**", "", *rows, ""])


def _dossier(model: ReportModel) -> list[str]:
    if not (dossier := model.dossier):
        return []
    body = [_t(dossier.intro), ""]
    for group in dossier.groups:
        records = [record.display() for record in group.records]
        body += [f"### {_i(group.source)}", "", *_bullets(records)]
    return _section("Your Actual Leaked Data", body)


def _training_pile(model: ReportModel) -> list[str]:
    pile = model.training_pile
    if not pile or not pile.properties:
        return []
    rows = []
    for prop in pile.properties:
        url = _u(prop.sample_url)
        pages = counted(prop.capture_count, "saved page")
        example = f" (e.g. {url})" if url else ""
        rows.append(f"- **{_i(prop.target)}** - {pages}{example}")
    body = [_t(pile.intro), "", _t(pile.headline), "", *rows, ""]
    return _section("Your Content in the AI Training Pile", body)


def _changes(model: ReportModel) -> list[str]:
    c = model.changes
    if not c or not (c.new_findings or c.resolved_findings):
        return []
    body = [_t(c.intro), ""]
    for title, items in (
        ("New", c.new_findings),
        ("No Longer Present", c.resolved_findings),
    ):
        if items:
            body += [f"### {title}", "", *_bullets(items)]
    return _section("What Changed Since Last Scan", body)
