"""The logs of malware that stole passwords."""

import httpx
import pytest

from eidolon.sources.base import collect
from eidolon.sources.inputs import EmailInput
from eidolon.sources.stealer import Stealer


@pytest.mark.parametrize(
    "path, family",
    [
        (r"C:\Users\jane\metadata\setup.exe", "Unknown"),
        (r"C:\Temp\meta\a.exe", "Meta"),
        (r"C:\Temp\RedLineClient.exe", "Redline"),
        ("", "Unknown"),
    ],
)
def test_the_malware_family_and_the_user_agent(vendor, monkeypatch, path, family):
    monkeypatch.setenv("EIDOLON_USER_AGENT", "my-browser")

    def reply(request):
        assert request.headers["user-agent"] == "my-browser"
        return httpx.Response(200, json={"stealers": [{"malware_path": path}]})

    vendor["reply"] = reply
    [log] = collect(Stealer(), EmailInput(email="jane@b.com")).findings
    assert log.malware_family == family
