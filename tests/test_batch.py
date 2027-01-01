"""Scans of many targets at the same time."""

import pytest

from eidolon.app import batch
from eidolon.core import repository
from eidolon.core.request import ScanRequest
from tests.invented import remember


def test_a_line_can_have_each_field_of_a_scan():
    line = (
        "name:John Smith; state:CA; zip:94110; org:a.com; org:b.com; "
        "not-mine:https://x.com/js; employer:Acme: Inc; past-place:Reno; "
        "birth-date:1990; username:jsmith; hide:address; from:jsmith"
    )
    assert batch.parse_target(line) == ScanRequest(
        name="John Smith",
        state="CA",
        zip="94110",
        orgs=["a.com", "b.com"],
        not_mine=["https://x.com/js"],
        employers=["Acme: Inc"],
        past_places=["Reno"],
        birth_date="1990",
        username="jsmith",
        hide=["address"],
        start_from=["jsmith"],
    )


@pytest.mark.parametrize(
    "line, error",
    [
        ("email:a@b.com;frobnicate:yes", "frobnicate: Extra inputs"),
        ("email:nobody", "email: invalid email"),
        ("name:John Smith", "a name alone also needs"),
        (";;;", "give an email"),
        ("jsmith", "jsmith: Extra inputs"),
    ],
)
def test_a_wrong_line_gives_an_error(line, error):
    with pytest.raises(ValueError, match=error):
        batch.parse_target(line)


class TestRunBatch:
    def test_three_targets_under_concurrency_2(self):
        people = [
            remember(ScanRequest(email="test@example.com")).id,
            remember(ScanRequest(phone="+14155550100")).id,
            remember(ScanRequest(name="John Smith", state="CA")).id,
        ]
        states = batch.run_batch(people, max_concurrency=2)
        assert [s.classifications[0].type for s in states] == ["email", "phone", "name"]
        assert len({s.person for s in states}) == 3
        for state in states:
            assert len(repository.scans(state.person)) == 1

    def test_one_person_is_not_scanned_two_times(self):
        both = [remember(ScanRequest(email=x)).id for x in ("a@b.com", "A@b.com")]
        with pytest.raises(ValueError, match="two targets are the same person"):
            batch.run_batch(both)

    def test_batch_rejects_bad_concurrency(self):
        with pytest.raises(ValueError):
            batch.run_batch(["abcd1234"], max_concurrency=0)

    def test_empty_targets(self):
        assert batch.run_batch([]) == []
