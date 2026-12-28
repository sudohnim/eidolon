"""A small hash of each profile picture, to find copies of one picture.

It does not compare faces: only copies of one picture match.
"""

from __future__ import annotations

import io
import logging
import re
import warnings
from concurrent.futures import wait
from contextvars import copy_context
from urllib.parse import urlsplit

import httpx
from PIL import Image, ImageStat

from eidolon.config import is_test_mode
from eidolon.core.findings import Account
from eidolon.core.state import ScanState
from eidolon.pipeline.decisions import rejected
from eidolon.sources._http import client
from eidolon.utils import daemon_future

logger = logging.getLogger(__name__)

MAX_PICTURES = 40
MAX_BYTES = 5_000_000
#: for all pictures together, because they load at the same time
MAX_SECONDS = 15


def picture_hash(data: bytes) -> int | None:
    """A 64-bit hash of the light changes, None for a flat or broken image."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            picture = Image.open(io.BytesIO(data), formats=("JPEG", "PNG", "WEBP"))
            grey = picture.convert("L")
    except Exception:
        return None
    if ImageStat.Stat(grey).stddev[0] < 15:
        return None
    px = grey.resize((9, 8)).tobytes()
    bits = [px[y * 9 + x] > px[y * 9 + x + 1] for y in range(8) for x in range(8)]
    # a logo on a plain background has few changes, and matches other logos
    return sum(b << i for i, b in enumerate(bits)) if 12 <= sum(bits) <= 52 else None


def _url(account: Account) -> str:
    url = str((account.payload.get("profile") or {}).get("image") or "")
    parts = urlsplit(url)
    if parts.scheme != "https" or not re.search(r"\.[a-z]{2,}$", parts.hostname or ""):
        return ""
    if (parts.hostname or "").endswith("gravatar.com"):
        # without this, Gravatar sends a default picture
        return f"https://{parts.hostname}{parts.path}?d=404&s=200"
    return "" if "default" in parts.path.lower() else url


def _fetch(url: str) -> int | None:
    try:
        timeout = httpx.Timeout(10.0)
        http = client(timeout=timeout, public_only=True)
        with http, http.stream("GET", url) as resp:
            if resp.status_code != 200:
                return None
            data = b""
            for chunk in resp.iter_bytes():
                data += chunk
                if len(data) > MAX_BYTES:
                    return None
        return picture_hash(data)
    except httpx.HTTPError:
        return None


def picture_node(state: ScanState) -> ScanState:
    """Add the hash of the profile picture to each account."""
    if is_test_mode():
        return state
    accounts = [a for a in state.findings_of(Account) if _url(a)]
    accounts = sorted(accounts, key=lambda a: not rejected(state, a))[:MAX_PICTURES]
    if len(accounts) < 2:
        return state
    futures = [daemon_future(copy_context().run, _fetch, _url(a)) for a in accounts]
    done, _ = wait(futures, timeout=MAX_SECONDS)
    # by identity: a copy of the finding can be equal
    updates = {
        id(a): a.model_copy(update={"payload": {**a.payload, "picture": f"{h:x}"}})
        for a, f in zip(accounts, futures)
        if f in done and (h := f.result()) is not None
    }
    logger.info("pictures: %d compared", len(updates))
    findings = [updates.get(id(f), f) for f in state.findings]
    return state.model_copy(update={"findings": findings})
