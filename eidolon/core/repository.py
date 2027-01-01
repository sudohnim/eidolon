"""The scans on the disk, one JSON file for each scan in the folder of its person.

Only this module knows where a scan is.
"""

from __future__ import annotations

import hmac
import json
import secrets
import tempfile
import threading
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

from pydantic import ValidationError

from eidolon import config
from eidolon.core.state import ScanState

#: person -> the newest scan of this process. The files have no plaintext password
_live: dict[str, ScanState] = {}


_KEY_LOCK = threading.Lock()

LOG_NAME = "log.jsonl"

#: "found" has the findings of all sources
_COPIES = {"results": {"__all__": {"findings"}}}


def output_dir() -> Path:
    return Path(config.get("RESULTS_OUTPUT_PATH"))


def folder(person: str) -> Path:
    """All data of one person."""
    return output_dir() / "people" / person


def file_name(when: datetime) -> str:
    """The names of the scans have the same order as their times."""
    return f"scan_{when.astimezone(timezone.utc):%Y-%m-%dT%H%M%S_%f}.json"


def path_of(state: ScanState) -> Path:
    return folder(state.person) / file_name(state.scanned_at)


def scans(person: str) -> list[Path]:
    """The scans of a person, the oldest first."""
    return sorted(folder(person).glob("scan_*.json"))


def keep(state: ScanState) -> None:
    """Keep a scan of this session in memory: its file has no password."""
    _live[state.person] = state
    while len(_live) > 20:
        _live.pop(next(iter(_live)))


def forget(person: str) -> None:
    _live.pop(person, None)


def save(state: ScanState) -> Path:
    data = _pack(state.model_dump(mode="json", exclude=_COPIES))
    return write(path_of(state), json.dumps(data, indent=2, ensure_ascii=False))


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


def log(person: str, event: str) -> None:
    """One line for a scan, or for a look at the leaked passwords. It raises OSError:
    without the line, the event does not happen."""
    line = {"event": event, "at": datetime.now(timezone.utc).isoformat()}
    with (folder(person) / LOG_NAME).open("a", encoding="utf-8") as file:
        file.write(json.dumps(line) + "\n")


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


def live_state(person: str) -> ScanState | None:
    return _live.get(person)


def load(person: str) -> ScanState:
    """The newest scan of a person. Raises an error that the user can read."""
    if not (paths := scans(person)):
        raise FileNotFoundError("there is no scan of this person yet")
    data = read(paths[-1])
    try:
        data["findings"]  # the first format has no list of results
        return ScanState.model_validate(data | {"person": person})
    except (KeyError, ValidationError):
        raise ValueError(
            "the last scan of this person is from an old version of eidolon: scan again"
        ) from None


def last_scan(state: ScanState) -> dict:
    """The scan of the same person before this one, or {}."""
    now = path_of(state).name
    older = [path for path in scans(state.person) if path.name < now]
    return read(older[-1]) if older else {}


@lru_cache(maxsize=4)
def _text(path: Path, changed: int) -> str:
    """One scan compares itself several times with the last one."""
    return path.read_text()


def read(path: Path) -> dict:
    """The file of a scan, as it is on the disk."""
    return _unpack(json.loads(_text(path, path.stat().st_mtime_ns)))
