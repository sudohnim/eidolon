"""A public record keeps the link to its page."""

import httpx
import pytest

from eidolon.report.builders import _coverage_subitems
from eidolon.sources.base import collect
from eidolon.sources.fec import Fec
from eidolon.sources.inputs import NameInput, PhoneInput
from eidolon.sources.ny_corporations import NyCorporations, NyCorporationsInput
from eidolon.sources.opencorporates import OpenCorporates
from eidolon.sources.phone_registers import PhoneRegisters
from eidolon.sources.public_records import PublicRecords
from eidolon.sources.sec import Sec

NAME = NameInput(name="John Doe", state="NY")


@pytest.mark.parametrize(
    "tool, inp, start",
    [
        (Fec, NAME, "https://www.fec.gov/data/"),
        (Sec, NAME, "https://www.sec.gov/"),
        (PublicRecords, NAME, "https://"),
        (NyCorporations, NyCorporationsInput(name="John Doe"), "https://data.ny.gov/"),
    ],
)
def test_each_record_has_a_link(tool, inp, start):
    found = collect(tool(), inp).findings
    assert found and all(f.url.startswith(start) for f in found)


def test_the_report_links_the_court_case():
    found = collect(PublicRecords(), NAME).findings
    case = _coverage_subitems("public_records", found)[0]
    assert case.startswith("[Doe v. Acme Corp](https://www.courtlistener.com/docket/")
    assert "1:23-cv-00123" in case


def test_a_company_role_has_the_name_the_state_and_the_link(vendor, monkeypatch):
    monkeypatch.setenv("OPENCORPORATES_API_KEY", "x")
    url = "https://opencorporates.com/officers/1"

    def reply(request):
        assert request.url.params["jurisdiction_code"] == "us_ny"
        names = ("JOHN P. DOE", "John Doeman", "Doe Johnson")
        company = {"name": "Acme"}
        officers = [
            {"officer": {"name": n, "opencorporates_url": url, "company": company}}
            for n in names
        ]
        return httpx.Response(200, json={"results": {"officers": officers}})

    vendor["reply"] = reply
    [record] = OpenCorporates().run(NAME).records
    assert (record.person, record.url) == ("JOHN P. DOE", url)


def test_a_phone_record_links_to_the_entry(vendor):
    def reply(request):
        assert "415" in str(request.url)
        row = {"total": 0, "name": "John Doe"}
        return httpx.Response(200, json=[row])

    vendor["reply"] = reply
    found = collect(PhoneRegisters(), PhoneInput(phone="+14155550100")).findings
    links = [f.payload["url"] for f in found if f.kind == "phone_record"]
    assert links and all("4155550100" in link for link in links)
