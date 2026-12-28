"""A scan of an older version still opens. Each file comes from that version."""

import json
from pathlib import Path

import pytest

from eidolon import fix
from eidolon.app import runner
from eidolon.core import repository
from eidolon.core.authorization import Authorization
from eidolon.mcp import server
from eidolon.report import render

FOLDER = Path(__file__).parent / "fixtures/scans"


def _copy(name, folder):
    scan_id = "old" + name.replace("-", "")[2:]
    text = (FOLDER / f"{name}.json").read_text()
    (folder / f"{name}_{scan_id}.json").write_text(text)
    return scan_id


@pytest.fixture(params=["2026-12-24", "2026-12-25", "2026-12-26"])
def old(request, output_folder):
    return _copy(request.param, output_folder)


def test_a_scan_of_the_first_format_asks_for_a_new_scan(output_folder):
    scan_id = _copy("2026-06-24", output_folder)
    assert [s.scan_id for s in repository.list_scans()] == [scan_id]
    for read in (server.get_plan, server.get_report):
        with pytest.raises(ValueError, match="old version of eidolon: scan again"):
            read(scan_id)


def test_an_old_scan_has_a_report_and_a_plan(old):
    assert [s.scan_id for s in repository.list_scans()] == [old]
    report = render(repository.load(old))
    assert "testuser@example.com" in report and "EatStreet" in report
    assert "hunter2" not in report
    assert len(server.get_plan(old)["leaks"]) > 5


def test_a_new_scan_compares_itself_with_an_old_one(old):
    new = runner.verify_scan(old, Authorization.unattested()).scan_id
    diff = repository.load(new).diff
    assert diff and diff.compared


def test_an_old_scan_of_a_company_says_so_and_can_be_deleted(output_folder, capsys):
    scan_id = _copy("2026-12-26", output_folder)
    (path,) = output_folder.glob("*.json")
    data = json.loads(path.read_text())
    staff = _copy("2026-12-25", output_folder)
    data |= {
        "classifications": [{"type": "company", "value": "Example LLC"}],
        "staff": [{"email": "jane@example.com", "scan_id": staff}],
    }
    path.write_text(json.dumps(data))
    for read in (server.get_plan, server.get_report):
        with pytest.raises(ValueError, match="eidolon now scans only people"):
            read(scan_id)
    fix.main(["report"])
    assert "testuser@example.com" in capsys.readouterr().out
    fix.main(["delete", scan_id, "--person", "--yes"])
    assert repository.list_scans() == []
