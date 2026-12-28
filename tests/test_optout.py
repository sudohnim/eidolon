"""The opt-out loop: what happened with each page on a people-search site."""

from datetime import date, timedelta

import pytest

from eidolon.app import runner
from eidolon.core import repository, subjects
from eidolon.core.optout import FOLLOWS, SEARCHED, OptOut
from eidolon.core.playbooks import version
from eidolon.core.request import ScanRequest

JANE = {"name": "Jane Quackenbush", "city": "Albany", "state": "NY"}
NUWBER = "https://nuwber.com/person/1"
STATES = list(FOLLOWS)


@pytest.mark.parametrize("before", STATES)
@pytest.mark.parametrize("after", STATES)
def test_only_the_table_lets_a_status_change(before, after):
    page = OptOut(site="nuwber.com", page=NUWBER, status=before)
    if after in FOLLOWS[before]:
        assert page.to(after).status == after
    else:
        with pytest.raises(ValueError, match="cannot become"):
            page.to(after)


def test_a_search_gives_only_what_it_can_find():
    search = OptOut(site="nuwber.com")
    for status in SEARCHED:
        assert search.to(status).to("not found").status == "not found"
    with pytest.raises(ValueError, match="cannot become 'sent'"):
        search.to("sent")


def test_a_request_is_not_sent_without_the_approval():
    assert [x for x in STATES if "sent" in FOLLOWS[x]] == ["approved"]
    # each status has a way out, and each way ends at a proof
    for start in STATES:
        seen, todo = set(), [start]
        while todo:
            if (one := todo.pop()) not in seen:
                seen.add(one)
                todo += FOLLOWS[one]
        assert "gone" in seen


def test_the_next_search_has_a_day():
    def days(status, before):
        page = "" if status == "not found" else NUWBER
        now = OptOut(site="nuwber.com", page=page, status=before).to(status, days=7)
        return now.check_on and (now.check_on - date.today()).days

    assert days("sent", "approved") == days("confirmed", "sent") == 7
    assert days("not found", "not searched") == days("gone", "sent") == 120
    assert days("approved", "found") is None


def test_the_status_stays_after_a_restart_and_goes_with_the_person():
    scan_id = runner.run_scan(ScanRequest(**JANE)).scan_id
    page = OptOut(
        site="nuwber.com", page=NUWBER, status="sent", playbook=version("nuwber.com")
    )
    with subjects.edit(repository.load(scan_id)) as subject:
        subject.add(subjects.Subject(optouts=[page]))
    # a later scan of the same person keeps it
    second = runner.run_scan(ScanRequest(**JANE)).scan_id
    [person] = subjects.everyone()
    assert person.optouts == [page]
    with subjects.edit(repository.load(second)) as subject:
        subject.add(subjects.Subject(optouts=[page.to("confirmed", days=1)]))
    [person] = subjects.everyone()
    [kept] = person.optouts
    assert kept.status == "confirmed"
    assert kept.check_on == date.today() + timedelta(days=1)
    subjects.forget(subjects.scans_of(second))
    assert subjects.everyone() == []
