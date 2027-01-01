"""One line for each scan, and for each look at the leaked passwords."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from eidolon import config

LOG_NAME = "audit.log.jsonl"


def record(event: str, **who: str) -> None:
    """Raises OSError: without the line, the event does not happen."""
    out = Path(config.get("RESULTS_OUTPUT_PATH"))
    out.mkdir(parents=True, exist_ok=True)
    line = {"event": event, **who, "at": datetime.now(timezone.utc).isoformat()}
    with (out / LOG_NAME).open("a", encoding="utf-8") as f:
        f.write(json.dumps(line) + "\n")
