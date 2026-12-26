"""The scans on the disk, one JSON file for each scan.

Only this module knows where a scan is. ``scan_id`` is the ``run_id`` of the scan.
"""

from __future__ import annotations

import json
import re
import tempfile
import uuid
from datetime import datetime
from pathlib import Path

from pydantic import BaseModel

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


def _output_dir() -> Path:
    return Path(config.get("RESULTS_OUTPUT_PATH"))


def save(state: ScanState) -> Path:
    """Write the scan, and keep it in memory for the reveal gate."""
    out = _output_dir()
    out.mkdir(parents=True, exist_ok=True)
    state.run_id = state.run_id or uuid.uuid4().hex[:8]
    _live[state.run_id] = state
    while len(_live) > 20:
        _live.pop(next(iter(_live)))
    name = f"{_file_label(state)}_{datetime.now():%Y-%m-%d}_{state.run_id}.json"
    path = scan_path(state.run_id) or out / name
    # a crash must not leave half a file
    with tempfile.NamedTemporaryFile("w", dir=out, suffix=".tmp", delete=False) as tmp:
        tmp.write(state.model_dump_json(indent=2))
    return Path(tmp.name).replace(path)


def _file_label(state: ScanState) -> str:
    label = _best_identifier([c.model_dump() for c in state.classifications])
    return re.sub(r"_+", "_", re.sub(r"[^\w.\-]", "_", label)).strip("_")


def live_state(scan_id: str) -> ScanState | None:
    return _live.get(scan_id)


def load(scan_id: str) -> ScanState:
    """A finished scan. Raises FileNotFoundError if there is none."""
    return live_state(scan_id) or ScanState.model_validate(load_scan_state(scan_id))


def scan_path(scan_id: str) -> Path | None:
    out = _output_dir()
    if not scan_id or not out.exists():
        return None
    return max(out.glob(f"*_{scan_id}.json"), default=None)


def load_scan_state(scan_id: str) -> dict:
    """The file of a scan, as it is on the disk."""
    path = scan_path(scan_id)
    if path is None:
        raise FileNotFoundError(f"no scan {scan_id!r}")
    return json.loads(path.read_text())


def _best_identifier(classifications: list) -> str:
    by_type: dict[str, str] = {}
    for c in classifications:
        if isinstance(c, dict) and c.get("type") and c.get("value"):
            by_type.setdefault(str(c["type"]), str(c["value"]))
    for kind in _IDENTIFIER_PRIORITY:
        if by_type.get(kind):
            return by_type[kind]
    return "unknown"


def list_scans() -> list[ScanRef]:
    """All scans on the disk, newest first. Another JSON file is not an error."""
    out = _output_dir()
    if not out.exists():
        return []
    dated: list[tuple[float, ScanRef]] = []
    for jp in out.glob("*.json"):
        try:
            data = json.loads(jp.read_text())
        except (json.JSONDecodeError, OSError, ValueError):
            continue  # unreadable / not JSON — not a scan artifact
        if not isinstance(data, dict) or not data.get("run_id"):
            continue  # not a scan-state dump
        scan_id = str(data["run_id"])
        mtime = jp.stat().st_mtime
        dated.append(
            (
                mtime,
                ScanRef(
                    scan_id=scan_id,
                    identifier=_best_identifier(data.get("classifications") or []),
                    date=datetime.fromtimestamp(mtime).strftime("%Y-%m-%d"),
                    path=str(jp),
                ),
            )
        )
    dated.sort(key=lambda t: t[0], reverse=True)
    return [ref for _, ref in dated]
