"""The files of an older version: each person of them gets a folder, and each scan
still opens. The files in fixtures/scans come from these versions.
"""

import json
from pathlib import Path

import pytest

from eidolon import main as cli
from eidolon.app import runner
from eidolon.core import people, repository
from eidolon.core.optout import OptOut
from eidolon.mcp import server
from eidolon.report import render
from tests.invented import ME

FOLDER = Path(__file__).parent / "fixtures/scans"
PAGE = OptOut(site="nuwber.com", page="https://nuwber.com/person/1", status="sent")


def _old_files(folder, *days):
    """What the version of December 2026 wrote for one person."""
    scans = {f"0000000{n}": f"{day}T10:00:00Z" for n, day in enumerate(days)}
    for scan, time in scans.items():
        text = (FOLDER / f"{time[:10]}.json").read_text()
        (folder / f"{time[:10]}_{scan}.json").write_text(text)
        (folder / f"testuser_{time[:10]}_{scan}.pdf").write_text("a report")
    person = {
        "id": "abcd1234",
        "changed_at": "2026-12-27T00:00:00Z",
        "signs": ["email:testuser@example.com"],
        "not_mine": ["1 Oak St"],
        "optouts": [PAGE.model_dump(mode="json")],
        "leaks": [
            {"id": "a", "leak": "A", "fix": {"skill": "profile-cleanup", "title": "A"}},
            {"id": "b", "leak": "B", "fix": {"skill": "broker-optout", "title": "B"}},
            {"id": "c", "leak": "C", "paths": ["p"]},
        ],
        "scans": scans,
    }
    (folder / "subjects").mkdir()
    (folder / "subjects/abcd1234.json").write_text(json.dumps(person))
    rows = [{"scan_id": x, "target": "Test User"} for x in scans]
    log = [json.dumps(x) for x in (*rows, {"scan_id": "0000000x", "target": "Bob"})]
    (folder / "audit.log.jsonl").write_text("\n".join(log) + "\n")


def test_the_old_files_of_a_person_go_into_one_folder(output_folder):
    _old_files(output_folder, "2026-12-24", "2026-12-26")
    [person] = people.everyone()
    assert (person.id, person.label) == ("abcd1234", "Test User, San Francisco, CA")
    assert (person.not_mine, person.optouts) == (["1 Oak St"], [PAGE])
    assert [x.id for x in person.leaks] == ["a"]
    left = [x for x in output_folder.rglob("*") if x.is_file()]
    assert person.details.email == "testuser@example.com"
    assert sorted(x.name for x in left if x.parent != output_folder) == [
        "details.toml",
        "log.jsonl",
        "person.json",
        "scan_2026-12-24T100000_000000.json",
        "scan_2026-12-24T100000_000000.pdf",
        "scan_2026-12-26T100000_000000.json",
        "scan_2026-12-26T100000_000000.pdf",
    ]
    assert {x.parent for x in left} - {output_folder} == {repository.folder("abcd1234")}
    assert repository.load("abcd1234").scanned_at.day == 26
    log = (repository.folder("abcd1234") / "log.jsonl").read_text()
    assert log.count("Test User") == len(log.splitlines()) == 2
    assert "Test User" not in (output_folder / "audit.log.jsonl").read_text()


def test_a_move_that_stopped_in_the_middle_continues(output_folder, monkeypatch):
    _old_files(output_folder, "2026-12-24", "2026-12-26")
    move, moved = Path.rename, []

    def rename(path, to):
        if len(moved) == 3:
            raise ValueError("the computer stops")
        moved.append(path)
        return move(path, to)

    monkeypatch.setattr(Path, "rename", rename)
    people.everyone()
    monkeypatch.undo()
    monkeypatch.setenv("RESULTS_OUTPUT_PATH", str(output_folder))
    [person] = people.everyone()
    assert person.label == "Test User, San Francisco, CA"
    assert len(repository.scans("abcd1234")) == 2
    assert not [*output_folder.glob("subjects/*"), *output_folder.glob("*.pdf")]


@pytest.mark.parametrize("day", ["2026-12-24", "2026-12-25", "2026-12-26"])
def test_an_old_scan_has_a_report_and_a_plan(output_folder, day):
    _old_files(output_folder, day)
    report = render(repository.load(people.named().id))
    assert "testuser@example.com" in report and "EatStreet" in report
    assert "hunter2" not in report
    assert server.status().count("\n| ") > 5
    # a new scan compares itself with it
    people.allow("abcd1234", ME)
    assert runner.scan_person("abcd1234").diff.compared


def test_a_scan_of_the_first_format_asks_for_a_new_scan(output_folder):
    _old_files(output_folder, "2026-06-24")
    for read in (server.status, server.get_report):
        with pytest.raises(ValueError, match="old version of eidolon: scan again"):
            read()
    cli.main(["delete", "test user", "--yes"])
    assert people.everyone() == []
