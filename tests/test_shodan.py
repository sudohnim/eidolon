"""The Shodan API adds the owner of a host to the free answer."""

import httpx
import pytest

from eidolon.sources import shodan
from eidolon.sources.base import collect
from eidolon.sources.inputs import IpInput
from eidolon.sources.shodan import Shodan

FREE = {"ports": [443], "hostnames": ["a.example"], "vulns": [], "cpes": [], "tags": []}
PAID = {"org": "Example LLC", "ports": [22], "vulns": {"CVE-2021-1": {}}}
EMPTY = dict.fromkeys(["org", "country_name", "ports", "hostnames", "vulns"])


@pytest.fixture
def ask(monkeypatch):
    monkeypatch.setenv("TEST_MODE", "false")
    monkeypatch.setenv("SHODAN_API_KEY", "sekret")

    def _ask(status: int, paid=PAID):
        def answer(request: httpx.Request) -> httpx.Response:
            if request.url.host == "internetdb.shodan.io":
                return httpx.Response(200, json=FREE)
            assert request.url.params["key"] == "sekret"
            return httpx.Response(status, json=paid if status == 200 else {})

        transport = httpx.MockTransport(answer)
        monkeypatch.setattr(
            shodan, "client", lambda **_: httpx.Client(transport=transport)
        )
        return collect(Shodan(), IpInput(ip="93.184.216.34"))

    return _ask


def test_the_two_answers_become_one_host(ask):
    [host] = ask(200).findings
    assert (host.org, host.ports) == ("Example LLC", [22, 443])
    assert host.vulns == ["CVE-2021-1"]


def test_an_empty_field_does_not_lose_the_host(ask):
    [host] = ask(200, EMPTY).findings
    assert (host.org, host.ports) == ("", [443])


@pytest.mark.parametrize(
    "status, locked", [(401, {"SHODAN_API_KEY": "rejected"}), (404, {}), (500, {})]
)
def test_the_free_answer_stays_when_the_api_gives_nothing(ask, status, locked):
    result = ask(status)
    assert [h.ports for h in result.findings] == [[443]]
    assert (result.status, result.locked_keys) == ("ok", locked)
    assert ("did not answer" in (result.detail or "")) == (status == 500)
