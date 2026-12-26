"""Blindspot #3 — the shared HTTP client retries transient failures with
backoff and honors Retry-After, but never retries a caller error (4xx≠429)."""

import httpx
import pytest

from eidolon.sources import _http


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch):
    monkeypatch.setattr(_http.time, "sleep", lambda _s: None)


def _client_over(handler) -> httpx.Client:
    """A client whose innermost transport is a MockTransport, wrapped by the
    real _RetryTransport under test."""
    return httpx.Client(transport=_http._RetryTransport(httpx.MockTransport(handler)))


def test_retries_transient_then_succeeds():
    calls = {"n": 0}

    def handler(request):
        calls["n"] += 1
        return httpx.Response(503 if calls["n"] < 3 else 200)

    with _client_over(handler) as c:
        assert c.get("https://x.test").status_code == 200
    assert calls["n"] == 3  # two 503s retried, third ok


@pytest.mark.parametrize("method, tries", [("GET", 2), ("POST", 1)])
def test_retries_a_dropped_connection_only_for_a_read(method, tries):
    calls = {"n": 0}

    def handler(request):
        calls["n"] += 1
        if calls["n"] == 1:
            raise httpx.RemoteProtocolError("Server disconnected")
        return httpx.Response(200)

    with _client_over(handler) as c:
        if method == "POST":
            with pytest.raises(httpx.RemoteProtocolError):
                c.post("https://x.test")
        else:
            assert c.get("https://x.test").status_code == 200
    assert calls["n"] == tries


def test_gives_up_after_max_retries():
    calls = {"n": 0}

    def handler(request):
        calls["n"] += 1
        return httpx.Response(503)

    with _client_over(handler) as c:
        assert c.get("https://x.test").status_code == 503
    assert calls["n"] == _http._MAX_RETRIES + 1  # initial + retries


def test_does_not_retry_client_error():
    calls = {"n": 0}

    def handler(request):
        calls["n"] += 1
        return httpx.Response(404)

    with _client_over(handler) as c:
        assert c.get("https://x.test").status_code == 404
    assert calls["n"] == 1  # 404 is the caller's fault, never retried


@pytest.mark.parametrize(
    "header, seconds",
    [
        ("5", 5.0),
        ("1.5", 1.5),
        ("", None),
        ("soon", None),
        ("Thu, 01 Jan 2015 00:00:00 GMT", 0.0),
        ("Thu, 01 Jan 2015 00:00:00 -0000", 0.0),
    ],
)
def test_the_time_that_a_vendor_asks_for(header, seconds):
    r = httpx.Response(429, headers={"Retry-After": header})
    assert _http._retry_after_seconds(r) == seconds


@pytest.mark.parametrize("wait, tries", [("9", 4), ("3600", 1)])
def test_a_long_wait_does_not_stop_the_scan(wait, tries, monkeypatch):
    waits, calls = [], []
    monkeypatch.setattr(_http.time, "sleep", waits.append)

    def handler(request):
        calls.append(request)
        return httpx.Response(429, headers={"Retry-After": wait})

    with _client_over(handler) as c:
        assert c.get("https://x.test").status_code == 429
    assert (len(calls), waits) == (tries, [9.0] * (tries - 1))
