"""Reverse phone lookup in public registers, and complaints about a number."""

import httpx
import pytest

from eidolon.core.merge import merge_findings
from eidolon.core.state import ScanState
from eidolon.report.builders import build_report_model
from eidolon.sources import phone_registers
from eidolon.sources.base import collect
from eidolon.sources.inputs import PhoneInput
from eidolon.sources.phone_registers import (
    PhoneEntry,
    PhoneRegisters,
    PhoneRegistersOutput,
    _human,
)
from eidolon.sources.registry import resolve_name


@pytest.fixture
def answer(monkeypatch):
    """Each register answers with rows; the queries are kept."""
    monkeypatch.setenv("TEST_MODE", "false")
    seen: dict[str, str] = {}

    def use(rows, status=200, total="0"):
        def reply(request):
            url = str(request.url.copy_with(query=None))
            seen[url] = request.url.params["$where"]
            if url == phone_registers.COMPLAINTS:
                body = [{"total": total, "last": "2024-02-01T00:00:00.000"}]
                return httpx.Response(200, json=body)
            return httpx.Response(status, json=rows if "eqw2-r5nb" in url else [])

        monkeypatch.setattr(
            phone_registers,
            "client",
            lambda **_: httpx.Client(transport=httpx.MockTransport(reply)),
        )
        return seen

    return use


ROW = {
    "first_name": "JANE",
    "last_name": "DOE",
    "company_name": "DOE LAW",
    "street_1": "1 ELM ST",
    "city": "QUEENS",
    "state": "NY",
    "zip": "11101",
    "year_admitted": "2010",
}


def test_each_register_gets_its_own_format(answer):
    seen = answer([ROW, ROW], total="2")
    out = PhoneRegisters().run(PhoneInput(phone="+12125550100"))
    assert [e.model_dump(exclude={"url"}) for e in out.entries] == [
        {
            "register_name": "New York attorneys",
            "person": "JANE DOE",
            "business": "DOE LAW",
            "address": "1 ELM ST, QUEENS, NY 11101",
            "year": "2010",
        }
    ]
    assert (out.complaints, out.last_complaint) == (2, "2024")
    assert len(seen) == len(phone_registers.REGISTERS) + 1
    for reg in phone_registers.REGISTERS:
        want = "in(2125550100)" if reg.numeric else "'(212) 555-0100'"
        assert want in seen[reg.url]


def test_a_foreign_number_and_a_failure_are_not_called_clean(answer):
    seen = answer([], status=500)
    result = collect(PhoneRegisters(), PhoneInput(phone="+442079460000"))
    assert not seen and "US numbers only" in result.detail
    result = collect(PhoneRegisters(), PhoneInput(phone="+12125550100"))
    assert "New York attorneys" in result.detail


@pytest.mark.parametrize(
    "listed, name",
    [
        ("DOE, JANE A", "Jane A Doe"),
        ("JANE DOE", "Jane Doe"),
        ("DOE PLUMBING LLC", ""),
        ("DOE & SONS", ""),
        ("DOE", ""),
    ],
)
def test_only_a_person_is_a_name(listed, name):
    assert _human(listed) == name


def _state(*people, phone="+14155550123"):
    entries = [PhoneEntry(register_name="Reg", person=p) for p in people]
    out = PhoneRegistersOutput(
        phone=phone, entries=entries, complaints=1, last_complaint="2024"
    )
    findings = PhoneRegisters().to_findings(out)
    return ScanState(findings=findings)


def test_the_complaints_about_two_numbers_are_two_results():
    first, second = (_state(phone=p).findings for p in ("+14155550123", "+14155550199"))
    titles = [f.title for f in merge_findings(first, second)]
    assert titles == [
        "1 complaint about calls from +14155550123",
        "1 complaint about calls from +14155550199",
    ]


def test_the_name_goes_to_the_other_sources_only_when_it_is_the_only_one():
    assert resolve_name(_state("DOE, JANE")) == "Jane Doe"
    assert resolve_name(_state("DOE, JANE", "ROE, RICHARD")) is None


def test_the_report_shows_the_records():
    groups = build_report_model(_state("DOE, JANE")).known_groups
    (group,) = [g for g in groups if g.title.endswith("With Your Phone Number")]
    assert group.items[0] == "DOE, JANE (Reg, no date)"
    assert "FCC, the last one in 2024" in group.items[-1]
