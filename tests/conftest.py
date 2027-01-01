"""Invented results, invented keys and a scratch output folder, before a test loads.

.env can hold real keys, and importing eidolon loads it.
"""

import os
import tempfile

import httpx
import pytest

os.environ["RESULTS_OUTPUT_PATH"] = tempfile.mkdtemp(prefix="eidolon-tests-")

from eidolon import config  # noqa: E402
from eidolon.core import people  # noqa: E402
from eidolon.core.optout import OptOut  # noqa: E402
from eidolon.core.playbooks import version  # noqa: E402
from tests import invented  # noqa: E402

invented.install()


@pytest.fixture(autouse=True)
def output_folder(tmp_path_factory, monkeypatch):
    """A scan of one test must not be an earlier scan for the next test."""
    folder = tmp_path_factory.mktemp("output")
    monkeypatch.setenv("RESULTS_OUTPUT_PATH", str(folder))
    return folder


@pytest.fixture
def approved(monkeypatch):
    """The user said yes to one request, to nuwber.com."""
    page = OptOut(
        site="nuwber.com",
        page="https://nuwber.com/person/1",
        status="approved",
        playbook=version("nuwber.com"),
        fields=["page link", "email", "state", "birth date"],
    )
    person = people.Person(
        id="41ab", consent=invented.ME, details=invented.JANE, optouts=[page]
    )
    monkeypatch.setattr(people, "everyone", lambda: [person])
    return page


@pytest.fixture
def real(monkeypatch):
    """The sources run, and the test answers their requests."""
    for (owner, name), value in invented.REAL.items():
        monkeypatch.setattr(owner, name, value)


@pytest.fixture
def vendor(real, monkeypatch):
    """No keys, and ``vendor["reply"]`` answers each HTTP request.

    The reply is a response, or a function that makes one from the request.
    """
    box = {"reply": httpx.Response(401, json={})}

    def handle(self, request):
        reply = box["reply"]
        r = reply(request) if callable(reply) else reply
        return httpx.Response(r.status_code, content=r.content, request=request)

    for key in config.SOURCE_KEYS:
        monkeypatch.setenv(key, "")
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", handle)
    monkeypatch.setattr("eidolon.sources._http._backoff_delay", lambda *_: 0)
    return box


@pytest.fixture
def dns(monkeypatch):
    """Host name -> address, for the sources that check it. Default: a public one."""
    names = {}

    def look_up(host, *_, **__):
        return [(0, 0, 0, "", (names.get(host, "93.184.216.34"), 0))]

    monkeypatch.setattr("socket.getaddrinfo", look_up)
    return names
