"""Common paths, fixture/data loading, and small shared helpers.

Single source of truth for where data and test fixtures live, so tools don't
each recompute ``Path(__file__).parent...`` chains.
"""

from __future__ import annotations

import json
import threading
from concurrent.futures import Future
from contextvars import copy_context
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

PACKAGE_DIR = Path(__file__).resolve().parent  # eidolon/
PROJECT_ROOT = PACKAGE_DIR.parent  # repo root
DATA_DIR = PACKAGE_DIR / "data"  # eidolon/data/
FIXTURES_DIR = PROJECT_ROOT / "tests" / "fixtures"  # repo/tests/fixtures/


def load_fixture(name: str) -> dict:
    """Load tests/fixtures/<name>_response.json as a dict (TEST_MODE payloads)."""
    return json.loads((FIXTURES_DIR / f"{name}_response.json").read_text())


def load_data(filename: str) -> Any:
    """Load a JSON file from eidolon/data/ (e.g. privacy_urls.json)."""
    return json.loads((DATA_DIR / filename).read_text())


def counted(n: int, thing: str, plural: str = "") -> str:
    """1 site, 2 sites"""
    return f"{n} {thing if n == 1 else plural or thing + 's'}"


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


def clean_url(url: str) -> str:
    """The link, or nothing for an address that only a program can read."""
    parts = urlsplit((url or "").strip())
    host, path = parts.netloc.lower().split("."), parts.path.lower().split("/")
    probe = (
        "api" in host + path
        # a person can have the username "lookup"
        or "lookup" in path[2:]
        or "email_available" in parts.path
        or "email=" in parts.query
    )
    return "" if probe else parts.geturl()


def daemon_future(fn: Callable[..., Any], *args: Any) -> Future:
    """Run ``fn`` on a daemon thread, so a hung vendor cannot delay the exit."""
    future: Future = Future()
    context = copy_context()

    def work() -> None:
        try:
            future.set_result(context.run(fn, *args))
        except BaseException as exc:
            future.set_exception(exc)

    threading.Thread(target=work, daemon=True).start()
    return future
