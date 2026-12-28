"""One list of leaks, each with its proof and its fix."""

from datetime import date, timedelta

import pytest

from eidolon.app import runner
from eidolon.core.findings import (
    FINDING_TYPES,
    Account,
    BrokerExposure,
    CorporateRecord,
    Severity,
)
from eidolon.core.leaks import Leak, LeakFix, in_order, progress
from eidolon.core.pages import SeenPage
from eidolon.core.request import ScanRequest
from eidolon.core.state import ScanState
from eidolon.pipeline.decisions import decision_node
from eidolon.pipeline.leaks import NO_LEAK, leaks_of
from eidolon.sources import websites
from eidolon.sources.registry import REGISTRY


def leak(name, days=None, effort=2, **fields):
    fix = LeakFix(skill="breach-response", title=name, days=days, effort=effort)
    return Leak(id=name, leak=name, fix=fix, **fields)


def test_a_change_gets_a_check_date_only_if_a_scan_can_prove_it():
    today = date.today()
    page = leak("page", days=7).answered("done")
    assert page.check_on == f"{today + timedelta(days=7)}"
    password = leak("password").answered("done")
    assert (password.done_on, password.check_on) == (f"{today}", "")
    again = page.answered("open")
    assert (again.status, again.done_on, again.check_on) == ("open", "", "")
    with pytest.raises(ValueError, match="open, done, accepted"):
        page.answered("closed")


def test_the_critical_leaks_come_first_then_the_easiest():
    leaks = [
        leak("closed", status="closed", severity=Severity.CRITICAL),
        leak("hard", effort=5, severity=Severity.HIGH),
        leak("easy", effort=1, severity=Severity.LOW),
        leak("private", effort=5, paths=["p"]),
        leak("critical", effort=6, severity=Severity.CRITICAL),
        leak("maybe", status="undecided", effort=0),
    ]
    assert [x.id for x in in_order(leaks)] == [
        *("critical", "private", "easy", "hard", "maybe", "closed")
    ]


@pytest.fixture
def full():
    target = ScanRequest(
        email="test@example.com", name="John Smith", state="CA", phone="+14155550100"
    )
    page = SeenPage(url="https://nuwber.com/person/1", name="John Smith", age="41")
    return runner.add_page(runner.scan_person(target), page, False)


def test_each_open_leak_says_what_a_stranger_can_do(full):
    leaks = [x for x in leaks_of(full) if x.status == "open"]
    assert len(leaks) > 10 and [x.leak for x in leaks if not x.harm] == []


def test_the_progress_counts_only_what_the_user_wants_to_close():
    states = ("closed", "closed", "open", "done", "unchecked", "undecided", "accepted")
    assert progress(leak(s, status=s) for s in states) == "2 of 5 leaks closed"


def test_each_result_gives_a_leak_or_has_a_reason(full):
    shown = {page for x in leaks_of(full) for page in x.pages}
    with_page = {x.fix.inputs.get("site") for x in leaks_of(full)}
    for f in full.findings:
        assert (
            f.dedup_key in shown
            or f.kind in NO_LEAK
            or f.payload.get("other_person")
            or getattr(f, "platform", "-") in with_page
        ), f.dedup_key
    seen = {f.kind for f in full.findings}
    assert {t().kind for t in FINDING_TYPES} <= seen | NO_LEAK.keys()


def test_each_source_finds_a_leak_that_a_person_can_close(monkeypatch):
    own = {"url": "https://janedoe.com", "title": "Jane Doe", "emails": ["j@b.test"]}
    out = websites.WebsitesOutput(checked=1, websites=[websites.Website(**own)])
    monkeypatch.setattr(websites.Websites, "run", lambda *_: out)
    target = ScanRequest(
        **{"email": "test@example.com", "username": "testuser", "name": "Test User"},
        **{"phone": "+14155552671", "city": "San Francisco", "state": "CA"},
    )
    leaks = runner.scan_person(target).leaks
    reasons = {source for leak in leaks for source in leak.sources}
    assert {spec.name for spec in REGISTRY} <= reasons


def test_each_leak_has_a_proof_and_each_question_has_a_value(full):
    leaks = leaks_of(full)
    assert len({x.id for x in leaks}) == len(leaks)
    for x in leaks:
        assert x.proof and x.fix.title, x.leak
        assert x.sources, x.leak
        if x.status == "undecided":
            assert x.fix.skill == "confirm-identity" and x.fix.inputs["values"], x.leak


def test_a_password_is_one_leak_also_with_two_sources(full):
    adobe = [x for x in leaks_of(full) if "password from Adobe" in x.leak]
    assert [len(x.pages) for x in adobe] == [2]


def test_a_page_of_an_unknown_site_gives_no_form():
    page = Account(
        dedup_key="account:odd",
        platform="Odd",
        url="https://odd.test/jane",
        confidence="confirmed",
        payload={"profile": {"fullname": "Jane Doe", "email": "j@b.com"}},
    )
    [found] = leaks_of(ScanState(findings=[page]))
    assert found.leak == (
        "Odd shows your real name (Jane Doe) and your email address (j@b.com)"
    )
    assert found.fix.inputs == {
        "site": "Odd",
        "page": "https://odd.test/jane",
        "facts": ["name: Jane Doe", "contact: j@b.com"],
    }


@pytest.mark.parametrize("answer, status", [("mine", "open"), ("not_mine", None)])
def test_a_broker_page_without_a_person_can_be_decided(answer, status):
    page = BrokerExposure(dedup_key="b", broker="Spokeo", domain="spokeo.com")
    state = ScanState(findings=[page])
    [question] = leaks_of(state)
    state = state.model_copy(update={answer: question.fix.inputs["values"]})
    leaks = leaks_of(decision_node(state))
    assert [x.status for x in leaks] == ([status] if status else [])


@pytest.mark.parametrize(
    "place, says",
    [
        ("CA", "CCPA"),
        ("TX", "law of your state"),
        ("NY", "has no such law"),
        ("Bavaria", "GDPR"),
        ("", "next scan"),
    ],
)
def test_a_removal_names_the_law_of_the_place(place, says):
    page = BrokerExposure(
        dedup_key="b", broker="Spokeo", domain="spokeo.com", confidence="confirmed"
    )
    [leak] = leaks_of(ScanState(location_state=place, findings=[page]))
    assert says in leak.fix.inputs["law"]
    assert ("drop" in leak.fix.inputs) is (place == "CA")


def test_a_profile_names_each_way_to_contact_the_person():
    for shown, says in (
        ({"email": "j@b.com"}, "your email address (j@b.com)"),
        ({"phone": "+14155550100"}, "your phone number (+14155550100)"),
        (
            {"email": "j@b.com", "phone": "+14155550100"},
            "your email and phone number (+14155550100, j@b.com)",
        ),
    ):
        page = Account(
            dedup_key="a", platform="Odd", confidence="confirmed", payload={}
        )
        page.payload["profile"] = shown
        [found] = leaks_of(ScanState(findings=[page]))
        assert found.leak == f"Odd shows {says}"


def test_a_change_of_a_company_record_names_its_register():
    for name, title in (("", "the register"), ("Ohio companies", "Ohio companies")):
        page = CorporateRecord(
            dedup_key="c", company_name="Q LLC", confidence="confirmed"
        )
        page.payload["register_name"] = name
        [leak] = leaks_of(ScanState(findings=[page]))
        assert leak.fix.title == f"Change what {title} shows"


def test_a_removal_has_what_the_site_needs():
    page = BrokerExposure(
        dedup_key="b", broker="MyLife", domain="mylife.com", confidence="confirmed"
    )
    [leak] = leaks_of(ScanState(findings=[page]))
    assert leak.fix.inputs["playbook"] == "mylife.com"


def test_sites_that_train_ai_give_one_leak_with_their_settings():
    def account(platform, **more):
        return Account(dedup_key=platform, title=platform, platform=platform, **more)

    mine = [account(p, confidence="confirmed") for p in ("LinkedIn", "Tumblr", "Etsy")]
    maybe = account("WordPress", confidence="possible")
    leaks = leaks_of(ScanState(findings=[*mine, maybe]))
    [leak] = [x for x in leaks if "train AI" in x.leak]
    assert leak.leak.startswith("LinkedIn and Tumblr can train")
    assert [s.split(":")[0] for s in leak.fix.inputs["settings"]] == [
        *("LinkedIn", "Tumblr")
    ]
    assert leak.pages == ["LinkedIn", "Tumblr"]
    assert leak.fix.skill == "profile-cleanup"
