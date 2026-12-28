"""The list of scans comes from the content of the files."""

import json
import os
from datetime import datetime, timezone

os.environ.setdefault("TEST_MODE", "true")

import pytest  # noqa: E402

from eidolon.core import repository, runner  # noqa: E402
from eidolon.core.request import ScanRequest  # noqa: E402
from eidolon.core.state import ScanState  # noqa: E402
from eidolon.pipeline.intake import intake  # noqa: E402


def _write_scan(out, name, *, run_id, classifications):
    (out / f"{name}.json").write_text(
        json.dumps({"run_id": run_id, "classifications": classifications})
    )


def test_identifier_with_underscores_comes_from_json(tmp_path, monkeypatch):
    monkeypatch.setenv("RESULTS_OUTPUT_PATH", str(tmp_path))
    # filename identifier is the sanitized "john_q_public"; the JSON carries the
    # real one. Content wins.
    _write_scan(
        tmp_path,
        "john_q_public_2026-09-17_abcd1234",
        run_id="abcd1234",
        classifications=[{"type": "name", "value": "John Q Public"}],
    )
    scans = repository.list_scans()
    assert len(scans) == 1
    assert scans[0].scan_id == "abcd1234"
    assert scans[0].identifier == "John Q Public"  # from JSON, not the stem


def test_email_identifier_preferred_over_name(tmp_path, monkeypatch):
    monkeypatch.setenv("RESULTS_OUTPUT_PATH", str(tmp_path))
    _write_scan(
        tmp_path,
        "whatever_2026-09-17_ffff0000",
        run_id="ffff0000",
        classifications=[
            {"type": "name", "value": "Jane Doe"},
            {"type": "email", "value": "jane_doe@example.com"},
        ],
    )
    assert repository.list_scans()[0].identifier == "jane_doe@example.com"


def test_corrupt_and_non_scan_json_are_skipped(tmp_path, monkeypatch):
    monkeypatch.setenv("RESULTS_OUTPUT_PATH", str(tmp_path))
    _write_scan(
        tmp_path,
        "good_2026-09-17_00001111",
        run_id="00001111",
        classifications=[{"type": "email", "value": "a@b.com"}],
    )
    (tmp_path / "truncated_2026-09-17_dead.json").write_text('{"run_id": "dead"')  # bad
    (tmp_path / "sidecar.json").write_text('{"note": "not a scan"}')  # no run_id
    scans = repository.list_scans()
    assert [s.scan_id for s in scans] == ["00001111"]  # only the valid one, no crash


def test_an_answer_to_an_old_scan_does_not_make_it_the_newest(tmp_path, monkeypatch):
    monkeypatch.setenv("RESULTS_OUTPUT_PATH", str(tmp_path))
    old, new = (ScanState(run_id=x) for x in ("00000001", "00000002"))
    for state in (old, new, old):
        repository.save(state)
    assert [s.scan_id for s in repository.list_scans()] == ["00000002", "00000001"]


def test_a_scan_of_the_first_version_has_the_time_of_its_sources(tmp_path, monkeypatch):
    monkeypatch.setenv("RESULTS_OUTPUT_PATH", str(tmp_path))
    evidence = {"source": "fec", "retrieved_at": "2026-03-01T12:00:00+00:00"}
    results = {"fec": {"evidence": evidence}, "sec": {"evidence": None}}
    data = {"run_id": "0000000a", "raw_input": "name:Jane", "results": results}
    (tmp_path / "jane_2026-03-01_0000000a.json").write_text(json.dumps(data))
    assert repository.list_scans()[0].date == "2026-03-01"
    assert repository.load("0000000a").scanned_at.month == 3


@pytest.mark.parametrize("wrong", ["*", "", "?" * 8, "[a-f]*", "../x", "a_abcd1234"])
def test_a_pattern_is_not_a_scan_id(wrong):
    repository.save(ScanState(run_id="abcd1234"))
    with pytest.raises(FileNotFoundError):
        repository.load(wrong)


def test_no_file_name_shows_the_person(output_folder):
    state = intake(ScanRequest(name="Jane Doe", email="jane@b.com", state="NV"))
    state.scanned_at = datetime(2026, 1, 2, 20, tzinfo=timezone.utc)
    path = repository.save(state)
    old = path.replace(path.with_name(f"jane_b.com_2026-01-02_{state.run_id}.json"))
    assert repository.scan_path(state.run_id) == old
    assert repository.save(state) == path
    assert [p.name for p in output_folder.glob("*.json")] == [
        f"2026-01-02_{state.run_id}.json"
    ]
    assert not [p for p in output_folder.rglob("*") if "jane" in p.name.lower()]


def test_a_file_has_each_result_one_time_and_loses_nothing(output_folder):
    target = ScanRequest(email="test@example.com", name="John Smith", state="CA")
    state = runner.scan_person(target)
    path = repository.scan_path(state.run_id)
    first = json.loads(path.read_text())["found"]["findings"]
    assert len(first) == len(state.found.findings)
    assert sum("title" in row for row in first) < len(first) / 2
    repository._live.clear()
    again = repository.load(state.run_id)
    assert again.found.model_dump(mode="json") == state.found.model_dump(mode="json")


def test_a_scan_reads_an_earlier_one_one_time(output_folder, monkeypatch):
    target = ScanRequest(email="test@example.com", name="John Smith", state="CA")
    old = repository.scan_path(runner.scan_person(target).run_id)
    read, reads = type(old).read_text, []

    def count(path, *args, **kwargs):
        reads.append(path)
        return read(path, *args, **kwargs)

    monkeypatch.setattr(type(old), "read_text", count)
    runner.scan_person(target)
    assert reads.count(old) == 1
    repository.list_scans()
    reads.clear()
    assert len(repository.list_scans()) == 2 and not reads
