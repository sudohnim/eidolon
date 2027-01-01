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
def test_the_malware_family(vendor, path, family):
    vendor["reply"] = httpx.Response(200, json={"stealers": [{"malware_path": path}]})
    [log] = collect(Stealer(), EmailInput(email="jane@b.com")).findings
    assert log.malware_family == family
