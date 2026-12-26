"""An answer that a limit cuts says how much is missing."""

import httpx
import pytest

from eidolon.sources.base import collect
from eidolon.sources.commoncrawl import CommonCrawl, CommonCrawlInput
from eidolon.sources.courtlistener import CourtListener
from eidolon.sources.crtsh import Crtsh
from eidolon.sources.dehashed import Dehashed
from eidolon.sources.inputs import DomainInput, EmailInput, NameInput
from eidolon.sources.opencorporates import OpenCorporates
from eidolon.sources.whoxy import Whoxy

EMAIL = EmailInput(email="jane@b.com")
NAME = NameInput(name="Jane Doe")
DOMAINS = {"status": 1, "search_result": [{"domain_name": "a.com"}], "per_page": 100}
CERTS = [{"name_value": f"h{n}.b.com"} for n in range(502)]


@pytest.mark.parametrize(
    "tool, inp, answer, note",
    [
        (Dehashed, EMAIL, {"entries": [{"email": "jane@b.com"}], "total": 80}, "79"),
        (Whoxy, EMAIL, {**DOMAINS, "total_results": 700}, "695 more domains"),
        (CourtListener, NAME, {"results": [{}], "count": 40}, "39 more court cases"),
        (
            OpenCorporates,
            NAME,
            {"results": {"officers": [{}], "total_count": 5}},
            "4 more company roles",
        ),
        (Crtsh, DomainInput(domain="b.com"), CERTS, "2 more names"),
    ],
)
def test_a_cut_answer_has_a_note(vendor, monkeypatch, tool, inp, answer, note):
    for key in tool.requires:
        monkeypatch.setenv(key, "x")
    vendor["reply"] = httpx.Response(200, json=answer)
    assert note in (collect(tool(), inp).detail or "")


@pytest.mark.parametrize("pages, note", [(50, True), (49, False)])
def test_the_number_of_saved_pages_can_be_larger(vendor, pages, note):
    def reply(request):
        if "collinfo" in request.url.path:
            index = {"id": "CC-1", "cdx-api": "https://index.example/cdx"}
            return httpx.Response(200, json=[index])
        return httpx.Response(200, text='{"url": "https://a.com"}\n' * pages)

    vendor["reply"] = reply
    result = collect(CommonCrawl(), CommonCrawlInput(targets=["a.com"]))
    assert ("only 50 saved pages" in (result.detail or "")) is note
