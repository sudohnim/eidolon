"""Blindspot #1 — authorization / rules-of-engagement gate.

A scan targets a real person: the human surfaces require an operator + reason,
and every scan is written to an append-only audit log.
"""

import json
import os

import pytest

os.environ.setdefault("HIBP_API_KEY", "test")

from eidolon.core import repository  # noqa: E402
from eidolon.core.authorization import (  # noqa: E402
    AUDIT_LOG_NAME,
    Authorization,
    record_authorization,
)
from eidolon.core.findings import Credential  # noqa: E402
from eidolon.core.request import ScanRequest  # noqa: E402
from eidolon.core.state import ScanState  # noqa: E402
from eidolon.mcp import server  # noqa: E402


def test_authorization_requires_operator_and_reason():
    with pytest.raises(ValueError):
        Authorization(operator="", reason="x")
    with pytest.raises(ValueError):
        Authorization(operator="op", reason="  ")
    a = Authorization(operator="analyst", reason="IR case 42")
    assert a.is_attested and a.authorized_at is not None


def test_unattested_is_recorded_not_blocked():
    a = Authorization.unattested()
    assert a.operator == "unattested"
    assert a.is_attested is False


def test_record_writes_append_only_audit_without_secrets(tmp_path, monkeypatch):
    monkeypatch.setenv("RESULTS_OUTPUT_PATH", str(tmp_path))
    monkeypatch.setenv("TEST_MODE", "false")  # exercise the real write path
    auth = Authorization(operator="analyst", reason="authorized IR")
    record_authorization(auth, scan_id="abcd1234", target="a@b.com")
    record_authorization(auth, scan_id="efef5656", target="c@d.com")

    log = tmp_path / AUDIT_LOG_NAME
    rows = [json.loads(ln) for ln in log.read_text().splitlines()]
    assert [r["scan_id"] for r in rows] == ["abcd1234", "efef5656"]  # append-only
    assert rows[0]["operator"] == "analyst" and rows[0]["attested"] is True
    # audit never carries scan results / secrets — only the attestation + target
    assert set(rows[0]) == {
        "scan_id",
        "target",
        "operator",
        "reason",
        "attested",
        "authorized_at",
        "recorded_at",
    }


def test_mcp_scan_target_refuses_without_authorization():
    request = ScanRequest(email="test@example.com")
    with pytest.raises(ValueError, match="say who authorizes"):
        server.scan_target(authorized_by="", reason="", target=request)


def test_mcp_scan_batch_refuses_without_authorization():
    targets = [ScanRequest(email="a@b.com")]
    with pytest.raises(ValueError, match="say who authorizes"):
        server.scan_batch(authorized_by="op", reason="   ", targets=targets)


def test_each_reveal_is_in_the_audit_log(tmp_path, monkeypatch):
    monkeypatch.setenv("RESULTS_OUTPUT_PATH", str(tmp_path))
    monkeypatch.setenv("TEST_MODE", "false")
    found = Credential(dedup_key="c", database="Shop", password="hunter2")
    who = Authorization(operator="analyst", reason="IR case 42")
    repository.save(ScanState(run_id="abcd1234", findings=[found], authorization=who))
    log = tmp_path / AUDIT_LOG_NAME
    assert "hunter2" in server.reveal_credentials("abcd1234")
    server.reveal_credentials("abcd1234")
    rows = [json.loads(line) for line in log.read_text().splitlines()]
    assert [r["event"] for r in rows] == ["reveal_credentials"] * 2
    assert rows[0]["operator"] == "analyst" and "hunter2" not in log.read_text()
    log.unlink()
    log.mkdir()  # nobody can write to it
    with pytest.raises(OSError):
        server.reveal_credentials("abcd1234")
