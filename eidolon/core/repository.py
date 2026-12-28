"""The scans on the disk, one JSON file for each scan.

Only this module knows where a scan is. ``scan_id`` is the ``run_id`` of the scan.
"""

from __future__ import annotations

import hmac
import json
import re
import secrets
import tempfile
import threading
import uuid
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

from pydantic import BaseModel, ValidationError

from eidolon import config
from eidolon.core.state import ScanState

_IDENTIFIER_PRIORITY = ("email", "phone", "name", "username", "org", "scope", "company")


class ScanRef(BaseModel):
    scan_id: str
    identifier: str
    date: str
    path: str


#: unmasked states of this process; the files on disk hold no plaintext password
_live: dict[str, ScanState] = {}


_KEY_LOCK = threading.Lock()

#: "found" has the findings of all sources
_COPIES = {"results": {"__all__": {"findings"}}}


def as_dict(state: ScanState) -> dict:
    """The scan as in its file, without what the sources gave at first."""
    return state.model_dump(mode="json", exclude=_COPIES | {"found": True})


def output_dir() -> Path:
    return Path(config.get("RESULTS_OUTPUT_PATH"))


def save(state: ScanState) -> Path:
    """Write the scan, and keep it in memory for the reveal gate."""
    state.run_id = state.run_id or uuid.uuid4().hex[:8]
    _live[state.run_id] = state
    while len(_live) > 20:
        _live.pop(next(iter(_live)))
    old = scan_path(state.run_id)
    name = f"{state.scanned_at.astimezone():%Y-%m-%d}_{state.run_id}.json"
    data = _pack(state.model_dump(mode="json", exclude=_COPIES))
    path = write(output_dir() / name, json.dumps(data, indent=2, ensure_ascii=False))
    if old and old != path:
        old.unlink()
    return path


def _pack(data: dict) -> dict:
    """Of the first results, keep only what is not the same in ``findings``."""
    if data["found"]:
        now = {f["dedup_key"]: f for f in data["findings"]}
        for row in data["found"]["findings"]:
            same = now.get(row["dedup_key"], {})
            if same.get("kind") == row["kind"]:
                for field in same.keys() - {"dedup_key"}:
                    if row[field] == same[field]:
                        del row[field]
    return data


def _unpack(data: dict) -> dict:
    if found := data.get("found"):
        now = {f["dedup_key"]: f for f in data["findings"]}
        found["findings"] = [
            row if "kind" in row else now[row["dedup_key"]] | row
            for row in found["findings"]
        ]
    return data


def write(path: Path, text: str) -> Path:
    """Write a whole file: a crash must not leave half of it."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        "w", dir=path.parent, suffix=".tmp", delete=False
    ) as tmp:
        tmp.write(text)
    return Path(tmp.name).replace(path)


def private_mark(text: str) -> str:
    """The same short code for the same text. Without the key on this disk, nobody
    can use it to check a guess of the text."""
    path = output_dir() / "local.key"
    with _KEY_LOCK:
        if not path.exists():
            write(path, secrets.token_hex(32))
        key = path.read_text().encode()
    return hmac.new(key, text.encode(), "sha256").hexdigest()[:16]


def live_state(scan_id: str) -> ScanState | None:
    return _live.get(scan_id)


def load(scan_id: str) -> ScanState:
    """A finished scan. Raises an error that the user can read."""
    if state := live_state(scan_id):
        return state
    data = load_scan_state(scan_id)
    if not is_personal(data):
        raise ValueError(
            f"the scan {scan_id!r} is about a company or its hosts, and eidolon now "
            "scans only people"
        )
    try:
        data["findings"]  # the first format has no list of results
        return ScanState.model_validate(data)
    except (KeyError, ValidationError):
        raise ValueError(
            f"the scan {scan_id!r} is from an old version of eidolon: scan again"
        ) from None


def is_personal(data: dict) -> bool:
    """False for a scan of a company or of hosts, which an old version made."""
    given = data.get("classifications") or []
    return not any(c.get("type") in ("scope", "company") for c in given)


def scan_path(scan_id: str) -> Path | None:
    out = output_dir()
    # "*" is a pattern, and must not give the scan of another person
    if not re.fullmatch("[0-9a-zA-Z]+", scan_id) or not out.exists():
        return None
    return max(out.glob(f"*_{scan_id}.json"), default=None)


def files(scan_id: str) -> list[Path]:
    """The scan, and the reports that an older version wrote next to it."""
    path = scan_path(scan_id)
    return sorted(path.parent.glob(f"*_{scan_id}[._]*")) if path else []


def delete(scan_id: str) -> None:
    _live.pop(scan_id, None)
    for path in files(scan_id):
        path.unlink()


def load_scan_state(scan_id: str) -> dict:
    """The file of a scan, as it is on the disk."""
    path = scan_path(scan_id)
    if path is None:
        raise FileNotFoundError(f"no scan {scan_id!r}")
    return _read(path)


@lru_cache(maxsize=4)
def _text(path: Path, changed: int) -> str:
    """One scan compares itself several times with the last one."""
    return path.read_text()


def _read(path: Path) -> dict:
    """A scan as a dict. Raises ValueError if the file is not a scan."""
    data = json.loads(_text(path, path.stat().st_mtime_ns))
    if not isinstance(data, dict) or not data.get("run_id"):
        raise ValueError(f"{path.name} is not a scan")
    if not data.get("scanned_at"):  # a scan of version 0.1
        runs = (data.get("results") or {}).values()
        times = [(run.get("evidence") or {}).get("retrieved_at") for run in runs]
        written = datetime.fromtimestamp(path.stat().st_mtime, timezone.utc)
        data["scanned_at"] = max(filter(None, times), default=written.isoformat())
    return _unpack(data)


def _best_identifier(classifications: list) -> str:
    by_type: dict[str, str] = {}
    for c in classifications:
        if isinstance(c, dict) and c.get("type") and c.get("value"):
            by_type.setdefault(str(c["type"]), str(c["value"]))
    for kind in _IDENTIFIER_PRIORITY:
        if by_type.get(kind):
            return by_type[kind]
    return "unknown"


@lru_cache(maxsize=10_000)
def _listed(path: Path, changed: int) -> tuple[datetime, ScanRef]:
    data = _read(path)
    when = datetime.fromisoformat(data["scanned_at"]).astimezone()
    ref = ScanRef(
        scan_id=str(data["run_id"]),
        identifier=_best_identifier(data.get("classifications") or []),
        date=f"{when:%Y-%m-%d}",
        path=str(path),
    )
    return when, ref


def list_scans() -> list[ScanRef]:
    """All scans on the disk, newest first. Another JSON file is not an error."""
    out = output_dir()
    if not out.exists():
        return []
    dated: list[tuple[datetime, ScanRef]] = []
    for path in out.glob("*.json"):
        try:
            dated.append(_listed(path, path.stat().st_mtime_ns))
        except (OSError, ValueError):
            continue
    dated.sort(key=lambda t: t[0], reverse=True)
    return [ref for _, ref in dated]
