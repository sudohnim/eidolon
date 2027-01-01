"""The scans on the disk."""

import json
from datetime import datetime, timedelta, timezone

from eidolon.app import runner
from eidolon.core import repository
from eidolon.core.request import ScanRequest
from tests.invented import intake, scan_person


def test_an_answer_to_an_old_scan_does_not_make_it_the_newest():
    new = intake(ScanRequest(email="a@b.com"))
    old = new.model_copy(update={"scanned_at": new.scanned_at - timedelta(days=1)})
    for state in (old, new, old):
        repository.save(state)
    assert len(repository.scans(new.person)) == 2
    assert repository.load(new.person).scanned_at == new.scanned_at


def test_no_file_name_shows_the_person(output_folder):
    state = intake(ScanRequest(name="Jane Doe", email="jane@b.com", state="NV"))
    state.scanned_at = datetime(2026, 1, 2, 20, tzinfo=timezone.utc)
    repository.save(state)
    files = [str(x.relative_to(output_folder)) for x in output_folder.rglob("*.json")]
    assert sorted(files) == [
        f"people/{state.person}/person.json",
        f"people/{state.person}/scan_2026-01-02T200000_000000.json",
    ]


def test_a_file_has_each_result_one_time_and_loses_nothing(output_folder):
    target = ScanRequest(email="test@example.com", name="John Smith", state="CA")
    state = scan_person(target)
    [path] = repository.scans(state.person)
    first = json.loads(path.read_text())["found"]["findings"]
    assert len(first) == len(state.found.findings)
    assert sum("title" in row for row in first) < len(first) / 2
    repository._live.clear()
    again = repository.load(state.person)
    assert again.found.model_dump(mode="json") == state.found.model_dump(mode="json")


def test_a_scan_reads_an_earlier_one_one_time(output_folder, monkeypatch):
    target = ScanRequest(email="test@example.com", name="John Smith", state="CA")
    person = scan_person(target).person
    [old] = repository.scans(person)
    read, reads = type(old).read_text, []

    def count(path, *args, **kwargs):
        reads.append(path)
        return read(path, *args, **kwargs)

    monkeypatch.setattr(type(old), "read_text", count)
    runner.scan_person(person)
    assert reads.count(old) == 1
