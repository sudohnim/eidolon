"""Scans of many targets at the same time."""

import pytest

from eidolon.app import batch
from eidolon.core.request import ScanRequest


def test_a_line_can_have_each_field_of_a_scan():
    line = (
        "name:John Smith; state:CA; zip:94110; org:a.com; org:b.com; "
        "not-mine:https://x.com/js; employer:Acme: Inc; past-place:Reno; "
        "birth-year:1990; username:jsmith; hide:address; from:jsmith"
    )
    assert batch.parse_target(line) == ScanRequest(
        name="John Smith",
        state="CA",
        zip_code="94110",
        orgs=["a.com", "b.com"],
        not_mine=["https://x.com/js"],
        employers=["Acme: Inc"],
        past_places=["Reno"],
        birth_year=1990,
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
        from eidolon.core.repository import scan_path

        states = batch.run_batch(
            [
                ScanRequest(email="test@example.com"),
                ScanRequest(phone="+14155550100"),
                ScanRequest(name="John Smith", state="CA"),
            ],
            max_concurrency=2,
        )
        # 3 independent states, input order preserved
        assert len(states) == 3
        run_ids = [s.run_id for s in states]
        assert len(set(run_ids)) == 3, "targets must not share a run_id"

        # each target has its own report artifact
        for state in states:
            if not state.run_id:
                raise AssertionError("batch state missing run_id")
            assert scan_path(state.run_id), f"no file for {state.run_id}"

    def test_batch_rejects_bad_concurrency(self):
        with pytest.raises(ValueError):
            batch.run_batch([ScanRequest(email="a@b.com")], max_concurrency=0)

    def test_empty_targets(self):
        assert batch.run_batch([]) == []
