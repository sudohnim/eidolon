"""A public record keeps the link to its page."""

import httpx

from eidolon.sources.base import collect
from eidolon.sources.fec import Fec
from eidolon.sources.inputs import NameInput, PhoneInput
from eidolon.sources.phone_registers import PhoneRegisters


def test_each_donation_has_a_link():
    found = collect(Fec(), NameInput(name="John Doe", state="NY")).findings
    assert found and all(f.url.startswith("https://www.fec.gov/data/") for f in found)


def test_a_phone_record_links_to_the_entry(vendor):
    def reply(request):
        assert "415" in str(request.url)
        row = {"total": 0, "name": "John Doe"}
        return httpx.Response(200, json=[row])

    vendor["reply"] = reply
    found = collect(PhoneRegisters(), PhoneInput(phone="+14155550100")).findings
    links = [f.payload["url"] for f in found if f.kind == "phone_record"]
    assert links and all("4155550100" in link for link in links)
