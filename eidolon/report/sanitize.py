"""Make text safe for Markdown.

A text from a source can hold control bytes, a false heading, a checkbox, an image or
a code block. ``sanitize_text`` keeps the line breaks, and ``sanitize_inline`` gives
one line.
"""

from __future__ import annotations

import re
from typing import Any

# C0 + C1 control chars, minus the whitespace we mean to keep (\n, \t, \r)
_CONTROL_RX = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u0080-\u009f]")
# a line's leading structural marker: heading run, bullet/quote/checkbox char,
# numbered-list marker, or a whitespace indent (defuses 4-space code fences)
_LEADING_MARKER_RX = re.compile(r"^(?:#{1,6}\s*|[->*\s]\s*|\d+[.)](?:\s+|$))+")
_INLINE_WS_RX = re.compile(r"[\n\t]+")
# an image loads without a click, and tells its owner who reads the report
_IMAGE_RX = re.compile(r"(!(?=\[)|<(?=[a-zA-Z/!?]))")
_URL_SCHEME_RX = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")


def _strip_control(value: Any) -> str:
    s = str(value) if value is not None else ""
    return _CONTROL_RX.sub("", s)


def sanitize_text(value: Any) -> str:
    """Dynamic text for a paragraph slot: keep newlines, defuse structure."""
    s = _strip_control(value).replace("\r\n", "\n").replace("\r", "\n")
    s = _IMAGE_RX.sub(r"\1 ", s)
    return "\n".join(_LEADING_MARKER_RX.sub("", line) for line in s.split("\n"))


def sanitize_inline(value: Any) -> str:
    """Dynamic text for a single-line slot (titles, bullets, list items)."""
    return _INLINE_WS_RX.sub(" ", sanitize_text(value)).strip()


def sanitize_url(value: Any) -> str:
    """A URL for a ``[link](url)`` / ``(url)`` target: no control bytes, no
    whitespace, no non-http(s) scheme. Returns ``""`` for anything that isn't a
    clean http(s) URL. Whitespace is rejected, never glued - joining fragments
    would happily turn ``.../opt-out ) javascript:alert(1)`` into a live link."""
    s = sanitize_text(value or "")
    if re.search(r"\s", s):
        return ""
    s = s.rstrip(".,;])}")
    if not _URL_SCHEME_RX.match(s):
        return ""
    if not s.lower().startswith(("http://", "https://")):
        return ""
    return s
