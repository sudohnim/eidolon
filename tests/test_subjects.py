"""One file for each person: it keeps what the user said over all scans."""

import json
import subprocess
import sys
from datetime import timedelta

import pytest

from eidolon import fix
from eidolon.app import runner
from eidolon.core import repository, subjects
from eidolon.core.leaks import Leak
from eidolon.core.request import ScanRequest
from eidolon.pipeline.intake import intake
from eidolon.pipeline.steps import save_node

JANE = {"name": "Jane Doe", "city": "Queens", "state": "NY"}
PAGE = "https://x.com/janed"

MARK = {
    "id": "a",
    "leak": "A",
    "status": "done",
    "fix": {"skill": "broker-optout", "title": "A"},
}


@pytest.fixture(autouse=True)
def folder(tmp_path, monkeypatch):
    monkeypatch.setenv("RESULTS_OUTPUT_PATH", str(tmp_path))
    return tmp_path


def scan(**request):
    return save_node(intake(ScanRequest(**request)))


def files(folder):
    return len(list((folder / "test-subjects").glob("*.json")))


def test_one_identifier_in_common_keeps_what_the_user_said(folder):
    first = scan(**JANE, mine=[PAGE], hide=["address"], orgs=["jane.com"])
    both = scan(**JANE, email="jane@b.com")
    last = scan(email="Jane@b.com", employers=["Acme"])
    for state in (both, last):
        assert (state.mine, state.hide) == ([PAGE], ["address"])
        assert [c.value for c in state.classifications if c.type == "org"] == [
            "jane.com"
        ]
    again = scan(**JANE)
    assert again.known.employers == ["Acme"]
    assert files(folder) == 1
    assert subjects.last_scan(first) == {}
    assert subjects.last_scan(both)["run_id"] == first.run_id
    assert subjects.last_scan(again)["run_id"] == last.run_id


@pytest.mark.parametrize(
    "other",
    [
        {**JANE, "city": "Reno", "state": "NV"},
        {"name": "Jane Doe", "email": "jane@b.com"},
        {**JANE, "birth_year": 1950},
        {**JANE, "middle_name": "Zoe"},
    ],
)
def test_a_namesake_has_another_file(other, folder):
    scan(**JANE, mine=[PAGE], birth_year=1990, middle_name="Ann")
    state = scan(**other)
    assert (state.mine, subjects.last_scan(state), files(folder)) == ([], {}, 2)


@pytest.mark.parametrize(
    "place", [{"state": "New York", "city": "queens "}, {"zip_code": "11102"}]
)
def test_one_place_has_more_than_one_form(place):
    scan(**JANE, zip_code="11102-1234", mine=[PAGE])
    assert scan(name="jane doe", **place).mine == [PAGE]


def test_a_scan_with_the_identifiers_of_two_files_joins_them(folder):
    scan(email="jane@b.com", mine=[PAGE], not_mine=["1 Oak St"])
    scan(username="janed", not_mine=[PAGE])
    assert files(folder) == 2
    state = scan(email="jane@b.com", username="janed")
    assert (state.mine, state.not_mine) == ([], ["1 Oak St", PAGE])
    assert files(folder) == 1


def test_a_shared_phone_does_not_mix_two_people(folder):
    phone = {"phone": "+15185550123"}
    scan(**JANE, **phone, mine=[PAGE])
    mark = scan(**{**JANE, "name": "Mark Doe"}, **phone, not_mine=["1 Oak St"])
    assert (mark.mine, files(folder)) == ([], 2)
    assert scan(**JANE, **phone).not_mine == []
    # the scan of the phone alone belongs to the newest one
    alone = scan(**phone)
    assert (alone.mine, alone.not_mine, files(folder)) == ([PAGE], [], 2)
    # a deletion leaves the other person
    subjects.forget(subjects.scans_of(mark.run_id))
    assert files(folder) == 1 and scan(**JANE).mine == [PAGE]


@pytest.mark.parametrize("name", ["M. Doe", "Mike Doe", "Michael Smith"])
def test_another_form_of_the_name_is_the_same_person(name, folder):
    scan(**{**JANE, "name": "Michael Doe"}, email="jane@b.com", mine=[PAGE])
    state = scan(**{**JANE, "name": name}, email="jane@b.com")
    assert (state.mine, files(folder)) == ([PAGE], 1)


def test_the_scans_of_an_older_version_make_the_files(folder):
    for number, place in enumerate(("NY", "NY", "CA")):
        data = {
            "run_id": f"0000000{number}",
            "raw_input": "name:Jane Doe",
            "classifications": [{"type": "name", "value": "Jane Doe", "raw": "x"}],
            "location_state": place,
            "findings": [{"kind": "of an old version"}],
            "mine": [PAGE] * (number == 0),
            "leaks": [MARK] * (number == 0),
            "scanned_at": f"2026-01-0{number + 1}T00:00:00Z",
        }
        (folder / f"x_0000000{number}.json").write_text(json.dumps(data))
    odd = {"run_id": "bad", "classifications": [{"type": "car", "value": "x"}]}
    (folder / "x_bad.json").write_text(json.dumps(odd))
    state = intake(ScanRequest(name="Jane Doe", state="NY"))
    assert (state.mine, files(folder)) == ([PAGE], 2)
    assert subjects.last_scan(state)["run_id"] == "00000001"
    with subjects.edit(state) as subject:
        assert [x.id for x in subject.leaks] == ["a"]


def test_the_file_keeps_the_last_answer_to_a_leak():
    state = scan(username="janed")
    for status in ("done", "open"):
        with subjects.edit(state) as subject:
            leak = Leak(**MARK | {"status": status})
            subject.add(subjects.Subject(leaks=[leak]))
        assert [x.status for x in subject.leaks if x.id == "a"] == [status]


def test_a_deleted_scan_is_not_the_last_one():
    old, new = scan(username="janed"), scan(username="janed")
    repository.scan_path(new.run_id).unlink()
    assert subjects.last_scan(scan(username="janed"))["run_id"] == old.run_id


def test_delete_removes_one_scan_then_the_person(folder, monkeypatch):
    jane = {"email": "jane@b.com"}
    first, second = scan(**jane).run_id, scan(**jane).run_id
    other = scan(email="other@b.com")
    old = repository.scan_path(first).with_suffix(".pdf")
    old.write_text("a report of an older version")
    monkeypatch.setattr("builtins.input", lambda _: "n")
    fix.main(["delete", first])
    assert repository.scan_path(first)
    fix.main(["delete", first, "--yes"])
    assert not repository.scan_path(first) and not old.exists()
    assert repository.live_state(first) is None and files(folder) == 2
    fix.main(["delete", scan(**jane).run_id, "--person", "--yes"])
    assert not repository.scan_path(second) and files(folder) == 1
    with pytest.raises(SystemExit, match="no such scan"):
        fix.main(["delete", "--older-than", "1", "--yes"])
    other.scanned_at -= timedelta(days=9)
    repository.save(other)
    fix.main(["delete", "--older-than", "7", "--yes"])
    assert files(folder) == 0 and not repository.list_scans()


def programs(*codes):
    """Run each code in its own program. All of them start their work together."""
    head = (
        "from eidolon.app import runner\n"
        "from eidolon.core import repository, subjects\n"
        "from eidolon.core.pages import SeenPage\n"
        "input(print('ready', flush=True) or '')\n"
    )
    started = [
        subprocess.Popen(
            [sys.executable, "-c", head + code],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )
        for code in codes
    ]
    for program in started:
        assert program.stdout.readline() == "ready\n"
    for program in started:
        program.stdin.write("\n")
        program.stdin.flush()
    assert [program.wait() for program in started] == [0] * len(codes)


def test_two_programs_keep_every_answer():
    state = scan(**JANE)
    code = """
state = repository.load("SCAN")
for number in range(40):
    with subjects.edit(state) as person:
        person.mine.append(f"WHO{number}")
"""
    code = code.replace("SCAN", state.run_id)
    programs(code.replace("WHO", "a"), code.replace("WHO", "b"))
    assert len(subjects.person_of(state).mine) == 80


def test_two_programs_change_one_scan_at_the_same_time():
    """Each one has read the scan before the other one changes it."""
    who = {"name": "Jane Quackenbush", "city": "Albany", "state": "NY"}
    scan_id = runner.run_scan(ScanRequest(email="you@example.com", **who)).scan_id
    leaks = repository.load(scan_id).leaks
    answers = [x.id for x in leaks if x.status == "open"]
    values = [x.fix.inputs["values"][0] for x in leaks if x.status == "undecided"]
    assert len(answers) >= 10 and len(values) >= 4
    code = """
state = repository.load("SCAN")
for id_ in ANSWERS:
    runner.answer(state, [id_], "done")
for value in VALUES:
    runner.decide(state, [], [value])
for number in range(5):
    url = f"https://nuwber.com/person/WHO{number}"
    page = SeenPage(url=url, name="Jane Quackenbush", addresses=["Albany, NY"])
    runner.add_page(state, page, False)
"""
    code = code.replace("SCAN", scan_id)
    programs(
        *(
            code.replace("ANSWERS", str(answers[n:10:2]))
            .replace("VALUES", str(values[n:4:2]))
            .replace("WHO", "ab"[n])
            for n in (0, 1)
        )
    )
    state = repository.load(scan_id)
    status = {x.id: x.status for x in state.leaks}
    assert {status[x] for x in answers[:10]} == {"done"}
    assert set(values[:4]) <= set(state.not_mine)
    pages = {r.url for f in state.findings for r in getattr(f, "records", [])}
    assert {
        f"https://nuwber.com/person/{w}{n}" for w in "ab" for n in range(5)
    } <= pages
