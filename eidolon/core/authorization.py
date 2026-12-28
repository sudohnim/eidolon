"""Who permitted a scan, and why.

The CLI and the MCP server require an operator and a reason. A call from code can
leave them out: the audit log then says "unattested". The log only grows, and it
holds the target but never a result.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path

from pydantic import BaseModel, Field, field_validator

from eidolon import config

logger = logging.getLogger(__name__)

AUDIT_LOG_NAME = "audit.log.jsonl"


class Authorization(BaseModel):
    """An operator's attestation that a scan is authorized."""

    operator: str
    reason: str
    authorized_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @field_validator("operator", "reason")
    @classmethod
    def _non_empty(cls, v: str) -> str:
        v = (v or "").strip()
        if not v:
            raise ValueError("say who authorizes the scan, and why")
        return v

    @classmethod
    def unattested(cls) -> "Authorization":
        """A recorded-but-unattested authorization (library/test callers that
        supplied none). Bypasses the non-empty validator on purpose so the scan
        is still logged rather than running silently off the books."""
        return cls.model_construct(
            operator="unattested",
            reason="no authorization supplied",
            authorized_at=datetime.now(timezone.utc),
        )

    @property
    def is_attested(self) -> bool:
        return self.operator != "unattested"


def record_authorization(auth: Authorization, *, scan_id: str, target: str) -> None:
    """Append one authorization to the append-only audit log.

    Never writes scan results or secrets. No-op in TEST_MODE so the suite does
    not accrete audit files. Best-effort: an audit-write failure is logged, it
    does not sink the scan.
    """
    try:
        _append(
            scan_id=scan_id,
            target=target,
            operator=auth.operator,
            reason=auth.reason,
            attested=auth.is_attested,
            authorized_at=auth.authorized_at.isoformat(),
        )
    except OSError as exc:  # audit is best-effort; never sink a scan on it
        logger.warning("could not write authorization audit entry: %s", exc)


def record_reveal(auth: Authorization, *, scan_id: str) -> None:
    """Raises OSError: without a line in the log, nobody sees the passwords."""
    _append(
        event="reveal_credentials",
        scan_id=scan_id,
        operator=auth.operator,
        reason=auth.reason,
    )


def _append(**entry: str | bool) -> None:
    if config.is_test_mode():
        return
    out = Path(config.get("RESULTS_OUTPUT_PATH"))
    out.mkdir(parents=True, exist_ok=True)
    entry["recorded_at"] = datetime.now(timezone.utc).isoformat()
    with (out / AUDIT_LOG_NAME).open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")
