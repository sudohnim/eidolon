"""Tie profiles together that show the same picture.

It compares small image hashes, not faces: only copies of one picture match.
"""

from __future__ import annotations

import io
import logging
import re
import warnings
from contextvars import copy_context
from urllib.parse import urlsplit

import httpx
from PIL import Image, ImageStat

from eidolon.config import is_test_mode
from eidolon.core.findings import Account, Confidence, confidence_rank
from eidolon.core.state import ScanState
from eidolon.sources._http import client
from eidolon.utils import daemon_future

logger = logging.getLogger(__name__)

MAX_PICTURES = 40
MAX_BYTES = 5_000_000
#: two different pictures differ in 12 bits or more, a copy in 0 to 4
SAME = 6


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
        with client(timeout=timeout) as http, http.stream("GET", url) as resp:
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
    """Mark the accounts that share a picture. The proof for one of them counts
    for the others, up to "probable"."""
    if is_test_mode():
        return state
    others = [a for a in state.rejected if isinstance(a, Account) and _url(a)]
    accounts = [a for a in state.findings_of(Account) if _url(a)]
    accounts = [*others, *accounts][:MAX_PICTURES]
    if len(accounts) < 2:
        return state
    futures = [daemon_future(copy_context().run, _fetch, _url(a)) for a in accounts]
    hashed = [(a, h) for a, f in zip(accounts, futures) if (h := f.result())]

    updates: dict[int, Account] = {}
    for account, own in hashed:
        twins = [
            a for a, h in hashed if a is not account and (h ^ own).bit_count() <= SAME
        ]
        if not twins:
            continue
        # by identity: a copy of the finding can be equal
        if any(t is o for t in twins for o in others):
            if account.confidence != Confidence.CONFIRMED:
                sign = "same picture as a result that you rejected"
                payload = {**account.payload, "other_person": sign}
                updates[id(account)] = account.model_copy(
                    update={"confidence": Confidence.UNVERIFIED, "payload": payload}
                )
            continue
        best = max((t.confidence for t in twins), key=confidence_rank)
        lifted = min(best, Confidence.PROBABLE, key=confidence_rank)
        updates[id(account)] = account.model_copy(
            update={
                "confidence": max(account.confidence, lifted, key=confidence_rank),
                "payload": {
                    **account.payload,
                    "same_picture": sorted(t.platform for t in twins),
                },
            }
        )
    logger.info("pictures: %d compared, %d shared", len(hashed), len(updates))
    findings = [updates.get(id(f), f) for f in state.findings]
    return state.model_copy(update={"findings": findings})
