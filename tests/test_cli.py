"""The commands of the CLI."""

import re
import subprocess
import sys

import pytest

from eidolon import commands, fix
from eidolon import main as cli
from eidolon.core.request import ScanRequest
from eidolon.core.state import ScanState
from tests.invented import remember, scan_person


def test_a_command_takes_the_id_or_the_name_of_a_person(capsys):
    with pytest.raises(
        SystemExit, match="there is no person yet: start asks who it is"
    ):
        fix.main(["report"])
    jane = scan_person(ScanRequest(name="Jane Doe", city="Reno", state="NV")).person
    fix.main(["report"])
    assert "# Your Privacy Report" in capsys.readouterr().out
    john = remember(ScanRequest(name="John Doe", state="CA")).id
    for name in (jane, "jane", "reno"):
        fix.main(["report", name])
        assert "# Your Privacy Report" in capsys.readouterr().out
    with pytest.raises(SystemExit, match="there is no scan of this person yet"):
        fix.main(["report", john])
    both = f"  {jane}  Jane Doe, Reno, NV\n  {john}  John Doe, CA"
    for name, problem in (("", "name the person"), ("doe", "name the person")):
        with pytest.raises(SystemExit) as caught:
            fix.main(["report", name])
        assert str(caught.value) == f"Error: {problem}. Eidolon knows:\n{both}"
    with pytest.raises(SystemExit, match="there is no person 'nope'. Eidolon knows:"):
        fix.main(["report", "nope"])


def test_a_scan_ends_with_a_few_lines(monkeypatch, capsys):
    monkeypatch.setenv("HIBP_API_KEY", "")
    jane = {"name": "Jane Quackenbush", "city": "Albany", "state": "NY"}
    remember(ScanRequest(email="a@b.com", **jane))
    monkeypatch.setattr("sys.argv", ["eidolon", "--email", "a@b.com"])
    cli.main()
    out = capsys.readouterr().out
    assert len(out.splitlines()) <= 15
    assert "a@b.com: " in out and " 3 critical\n" in out
    assert "  3. The password from EatStreet is public in plain text\n" in out
    assert "gave no answer, so there can be more leaks.\n" in out
    assert re.search(r"Left to do: \d+ searches\.\n", out)
    # each command that it names works
    monkeypatch.setattr("builtins.input", lambda _: "q")
    commands = re.findall(r"eidolon (\w+)", out)
    assert commands == ["fix", "optout", "report"]
    for command in commands:
        fix.main([command])


def test_a_scan_that_knows_no_name_has_no_people_search_sites(capsys):
    commands._print_end(ScanState(person="r1"))
    assert capsys.readouterr().out.splitlines() == [
        "",
        "unknown: 0 open leaks, 0 critical",
        "",
        "Next: eidolon fix",
        "For the report: eidolon report",
    ]


def test_a_place_without_a_name_gives_no_warning(monkeypatch, capsys):
    argv = ["eidolon", "--email", "test@example.com", "--city", "Reno", "--state", "NV"]
    monkeypatch.setattr("sys.argv", argv)
    monkeypatch.setattr("builtins.input", lambda _: "m")
    cli.main()
    assert "no effect" not in capsys.readouterr().out


def test_the_options_load_without_the_sources():
    code = "import sys, eidolon.main as m; m.build_parser(); print(*sys.modules)"
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    loaded = done.stdout.split()
    assert "eidolon.main" in loaded
    assert not {"httpx", "pydantic", "eidolon.sources.registry"} & set(loaded)
