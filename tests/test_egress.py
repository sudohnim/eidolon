"""How the sources reach the network: one proxy for all."""

import re
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import anyio
import httpx
import pytest
from pydantic import BaseModel

from eidolon.sources import _http
from eidolon.sources.base import Tool, collect
from eidolon.sources.gravatar import Gravatar
from eidolon.sources.inputs import EmailInput

SOURCES = sorted(Path(_http.__file__).parent.glob("*.py"))


@pytest.fixture
def asked(monkeypatch):
    """A proxy answers each request itself. This has the addresses."""
    found = []

    class Proxy(BaseHTTPRequestHandler):
        def do_GET(self):
            found.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *_):
            pass

    with HTTPServer(("127.0.0.1", 0), Proxy) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        address = f"http://127.0.0.1:{server.server_port}"
        monkeypatch.setenv("EIDOLON_PROXY", address)
        monkeypatch.setenv("EIDOLON_REQUIRE_PROXY", "true")
        yield found
        _http._connections(address).close()
        server.shutdown()


def test_each_request_goes_through_the_proxy(asked):
    with _http.client() as http:
        http.get("http://a.example/")
    with _http.client(public_only=True) as http:
        http.get("http://b.example/")

    async def get():
        async with _http.async_client() as http:
            await http.get("http://c.example/")

    anyio.run(get)
    assert asked == [f"http://{x}.example/" for x in "abc"]


def test_a_proxy_of_the_computer_is_not_used(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://other:1")
    with _http.client() as http:
        assert http.trust_env is False


@pytest.mark.parametrize("value", ["1", "true", "YES", "on"])
def test_no_request_without_the_necessary_proxy(monkeypatch, value):
    monkeypatch.setenv("EIDOLON_REQUIRE_PROXY", value)
    for start in (_http.client, _http.async_client):
        with pytest.raises(httpx.ProxyError):
            start()
    result = collect(Gravatar(), EmailInput(email="a@b.com"))
    assert (result.status, result.findings) == ("skipped", [])
    assert "a proxy is necessary" in result.detail


@pytest.mark.parametrize("path", SOURCES, ids=lambda p: p.stem)
def test_a_source_has_no_way_around_the_proxy(path):
    text = path.read_text()
    if path.stem != "_http":
        assert not re.search(r"httpx\.(Client|AsyncClient|get|post|request)\(", text)
        assert not re.search(r"\brequests\.\w+\(|urlopen|socket\.create", text)
    assert "subprocess" not in text


def test_a_client_does_not_wait_without_a_limit():
    with _http.client() as http:
        assert None not in http.timeout.as_dict().values()
        assert http.timeout.read <= 60


def test_the_evidence_names_each_host_that_got_a_request(real, monkeypatch):
    answer = httpx.MockTransport(lambda _: httpx.Response(200))
    monkeypatch.setattr(_http, "_connections", lambda _: answer)

    class Empty(BaseModel):
        pass

    class Vendor(Tool[Empty, Empty]):
        name = "vendor"
        input_schema = output_schema = Empty

        def _run(self, inp, log):
            with _http.client() as http:
                http.get("https://b.example/?q=secret")
            return Empty()

    class Both(Vendor):
        name = "both"

        def _run(self, inp, log):
            with _http.client() as http:
                http.get("https://a.example/")
            # a vendor runs in its own thread
            self._run_vendors([(Vendor(), inp)])
            return Empty()

    evidence = collect(Both(), Empty()).evidence
    assert evidence and evidence.source_host == "a.example, b.example"
