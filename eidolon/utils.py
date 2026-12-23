"""Common paths, fixture/data loading, and small shared helpers.

Single source of truth for where data and test fixtures live, so tools don't
each recompute ``Path(__file__).parent...`` chains.
"""

from __future__ import annotations

import json
import threading
import unicodedata
from concurrent.futures import Future
from functools import cache
from pathlib import Path
from typing import Any, Callable, cast

PACKAGE_DIR = Path(__file__).resolve().parent  # eidolon/
PROJECT_ROOT = PACKAGE_DIR.parent  # repo root
DATA_DIR = PACKAGE_DIR / "data"  # eidolon/data/
FIXTURES_DIR = PROJECT_ROOT / "tests" / "fixtures"  # repo/tests/fixtures/


def load_fixture(name: str) -> dict:
    """Load tests/fixtures/<name>_response.json as a dict (TEST_MODE payloads)."""
    return json.loads((FIXTURES_DIR / f"{name}_response.json").read_text())


def load_data(filename: str) -> object:
    """Load a JSON file from eidolon/data/ (e.g. ai_policies.json)."""
    return json.loads((DATA_DIR / filename).read_text())


def fold(text: str) -> str:
    """The text without accents, as US registers write a name."""
    text = text.translate(str.maketrans("đĐłŁøØ’", "dDlLoO'"))
    parts = unicodedata.normalize("NFKD", text)
    return "".join(c for c in parts if not unicodedata.combining(c))


@cache
def given_names(first: str) -> list[str]:
    """The first name, then its short and long forms: mike, michael, mikey."""
    first = fold(first).lower()
    groups = [g for g in cast(list, load_data("nicknames.json")) if first in g]
    return list(dict.fromkeys([first, *(name for g in groups for name in g)]))


def dedupe(values: list[str]) -> list[str]:
    """Order-preserving, case-insensitive de-duplication."""
    seen: set[str] = set()
    out: list[str] = []
    for v in values:
        key = v.lower()
        if v and key not in seen:
            seen.add(key)
            out.append(v)
    return out


#: URL markers that identify internal probe endpoints (Holehe/Blackbird API
#: URLs) — not user-facing profiles; misleading if rendered in a report.
BOGUS_URL_MARKERS = ("api.", "/api/", "email_available", "/lookup", "/users/lookup")


def clean_url(url: str) -> str:
    """Drop internal probe endpoints: they are not a user-facing profile and
    are misleading in a report."""
    u = (url or "").strip()
    if not u or any(m in u.lower() for m in BOGUS_URL_MARKERS):
        return ""
    return u


def daemon_future(fn: Callable[..., Any], *args: Any) -> Future:
    """Run ``fn`` on a daemon thread, so a hung vendor cannot delay the exit."""
    future: Future = Future()

    def work() -> None:
        try:
            future.set_result(fn(*args))
        except BaseException as exc:
            future.set_exception(exc)

    threading.Thread(target=work, daemon=True).start()
    return future
