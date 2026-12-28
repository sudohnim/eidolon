"""Keys, leaked values and personal data do not leave through a side door."""

import json
from unittest.mock import MagicMock

import httpx
import pytest

from eidolon import config
from eidolon.app import batch, runner
from eidolon.core import repository
from eidolon.core.authorization import Authorization
from eidolon.core.request import ScanRequest
from eidolon.mcp import server
from eidolon.sources.apify import Apify
from eidolon.sources.base import collect
from eidolon.sources.inputs import EmailInput, NameInput
from eidolon.sources.whoxy import Whoxy
from eidolon.utils import load_fixture


def test_a_failed_request_does_not_show_the_key_or_the_target(monkeypatch):
    def fail(self, request):
        return httpx.Response(500, request=request)

    monkeypatch.setenv("TEST_MODE", "false")
    monkeypatch.setenv("WHOXY_API_KEY", "sekret-key")
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", fail)
    sr = collect(Whoxy(), EmailInput(email="jane@b.com"))
    assert sr.status == "error" and "500" in sr.detail
    assert "sekret-key" not in sr.detail and "jane" not in sr.detail


def test_scrub_removes_a_key_outside_a_url(monkeypatch):
    monkeypatch.setenv("WHOXY_API_KEY", "sekret-key")
    assert config.scrub("bad key sekret-key") == "bad key ***"


def test_json_report_masks_leaked_values_and_reveal_shows_them():
    res = runner.run_scan(ScanRequest(email="test@example.com"))
    text = server.get_report(res.scan_id, "json")
    leaks = [f for f in json.loads(text)["findings"] if f["kind"] == "credential"]
    raw = repository.load_scan_state(res.scan_id)["findings"]
    hashes = [e["hashed_password"] for e in load_fixture("dehashed")["entries"]]
    assert leaks and any(hashes)
    saved = json.dumps(raw)
    assert not any(h in text or h in saved for h in hashes if h)
    assert {f.get("address", "") for f in leaks} <= {"", "********"}
    shown = server.reveal_credentials(res.scan_id)
    assert "hunter2" in shown and "exactly as they leaked" in shown

    repository._live.clear()
    after = server.reveal_credentials(res.scan_id)
    assert "hunter2" not in after and "never stored on disk" in after
    assert "exactly as they leaked" not in after
    assert "hash: ******** (MD5)" in after


@pytest.mark.parametrize("many", [False, True])
def test_the_audit_entry_is_written_before_the_scan(monkeypatch, many):
    from eidolon.core import authorization
    from eidolon.pipeline import steps

    log = []

    def broken(state):
        log.append(("scan", state.run_id))
        raise RuntimeError("scan died")

    def record(auth, *, scan_id, target):
        log.append((target, scan_id))

    monkeypatch.setattr(authorization, "record_authorization", record)
    monkeypatch.setattr(steps, "run_steps", broken)
    auth = Authorization(operator="op", reason="test")
    with pytest.raises(RuntimeError):
        if many:
            batch.run_batch([ScanRequest(email="a@b.com")], authorization=auth)
        else:
            runner.run_scan(ScanRequest(email="a@b.com"), auth)
    assert [what for what, _ in log] == ["a@b.com", "scan"]
    assert log[0][1] == log[1][1] != ""


def test_apify_does_not_run_around_the_proxy(monkeypatch):
    monkeypatch.setenv("TEST_MODE", "false")
    monkeypatch.setenv("APIFY_API_TOKEN", "t")
    monkeypatch.setenv("APIFY_ACTOR_ID", "a")
    monkeypatch.setenv("EIDOLON_PROXY", "http://127.0.0.1:9")
    inp = NameInput(name="Jane Doe", state="NV")
    sr = collect(Apify(), inp)
    assert sr.status == "error" and "proxy" in sr.detail


@pytest.mark.parametrize("opt_in", ["false", "true"])
def test_the_apify_actor_gets_the_scrapfly_key_only_on_request(monkeypatch, opt_in):
    from eidolon.sources import apify

    sent = {}

    class Client:
        def __init__(self, token):
            pass

        def actor(self, _):
            return self

        def call(self, run_input, **_):
            sent.update(run_input)

    monkeypatch.setattr(apify, "ApifyClient", Client)
    monkeypatch.setenv("TEST_MODE", "false")
    monkeypatch.setenv("APIFY_API_TOKEN", "t")
    monkeypatch.setenv("APIFY_ACTOR_ID", "a")
    monkeypatch.setenv("SCRAPFLY_API_KEY", "sekret-key")
    monkeypatch.setenv("APIFY_SEND_SCRAPFLY_KEY", opt_in)
    inp = NameInput(name="Jane Doe", state="NV")
    collect(Apify(), inp)
    assert ("scrapFlyApiKey" in sent) == (opt_in == "true")


@pytest.mark.parametrize("status", ["SUCCEEDED", "RUNNING"])
def test_the_apify_account_keeps_no_data_of_the_person(monkeypatch, status):
    from eidolon.sources import apify

    client = MagicMock()
    client.actor().call.return_value = MagicMock(status=status)
    client.dataset().iterate_items.return_value = [{"source": "X", "domain": "x.com"}]
    monkeypatch.setattr(apify, "ApifyClient", lambda _: client)
    monkeypatch.setenv("TEST_MODE", "false")
    monkeypatch.setenv("APIFY_API_TOKEN", "t")
    monkeypatch.setenv("APIFY_ACTOR_ID", "a")
    result = collect(Apify(), NameInput(name="Jane Doe", state="NV"))
    assert result.status == ("ok" if status == "SUCCEEDED" else "error")
    assert client.actor().call.call_args.kwargs["run_timeout"].total_seconds() == 90
    for store in (client.dataset, client.key_value_store, client.request_queue):
        store().delete.assert_called_once()
    assert client.run().abort.called == (status == "RUNNING")
