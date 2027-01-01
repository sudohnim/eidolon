"""The commands of the CLI."""

import re
import subprocess
import sys

import pytest

from eidolon import commands
from eidolon import main as cli
from eidolon.core.request import ScanRequest
from eidolon.core.state import ScanState
from eidolon.mcp import server
from tests.invented import remember, scan_person


def test_a_command_takes_the_id_or_the_name_of_a_person(capsys):
    with pytest.raises(SystemExit, match="there is no person yet"):
        cli.main(["delete"])
    jane = scan_person(ScanRequest(name="Jane Doe", city="Reno", state="NV")).person
    cli.main(["status", "--full"])
    assert "# Your Privacy Report" in capsys.readouterr().out
    john = remember(ScanRequest(name="John Doe", state="CA")).id
    for name in (jane, "jane", "reno"):
        cli.main(["status", "--full", name])
        assert "# Your Privacy Report" in capsys.readouterr().out
    with pytest.raises(SystemExit, match="there is no scan of this person yet"):
        cli.main(["status", "--full", john])
    both = f"  {jane}  Jane Doe, Reno, NV\n  {john}  John Doe, CA"
    for name, problem in (("", "name the person"), ("doe", "name the person")):
        with pytest.raises(SystemExit) as caught:
            cli.main(["status", "--full", name])
        assert str(caught.value) == f"Error: {problem}. Eidolon knows:\n{both}"
    with pytest.raises(SystemExit, match="there is no person 'nope'. Eidolon knows:"):
        cli.main(["status", "--full", "nope"])


def test_the_help_has_the_four_commands(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    out = capsys.readouterr().out
    assert len(out.splitlines()) <= 25
    for name in ("scan", "answer", "status", "delete"):
        assert f"    {name} " in out
    assert "--email" not in out


def test_without_a_command_the_status_comes(monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["eidolon"])
    cli.main()
    assert capsys.readouterr().out.endswith("To start: eidolon scan\n")
    scan_person(ScanRequest(name="Jane Doe", city="Reno", state="NV"))
    cli.main()
    assert capsys.readouterr().out == server.status() + "\n"


def test_a_scan_takes_a_person_or_the_options():
    with pytest.raises(SystemExit, match="not both"):
        cli.main(["scan", "jane", "--email", "a@b.com"])
    with pytest.raises(SystemExit, match="invalid email"):
        cli.main(["scan", "--email", "a"])


def test_a_scan_ends_with_a_few_lines(monkeypatch, capsys):
    monkeypatch.setenv("HIBP_API_KEY", "")
    jane = {"name": "Jane Quackenbush", "city": "Albany", "state": "NY"}
    remember(ScanRequest(email="a@b.com", **jane))
    monkeypatch.setattr("sys.argv", ["eidolon", "scan", "--email", "a@b.com"])
    cli.main()
    out = capsys.readouterr().out
    assert len(out.splitlines()) <= 15
    assert "a@b.com: " in out and " 3 critical\n" in out
    assert "  3. The password from EatStreet is public in plain text (" in out
    assert "gave no answer, so there can be more leaks.\n" in out
    assert re.search(r"Left to do: \d+ searches\.\n", out)
    # each command that it names works
    commands = re.findall(r"eidolon (\w+)", out)
    assert commands == ["answer", "status"]
    for command in commands:
        cli.build_parser().parse_args([command])


def test_a_scan_that_knows_no_name_has_no_people_search_sites(capsys):
    commands._print_end(ScanState(person="r1"))
    assert capsys.readouterr().out.splitlines() == [
        "",
        "unknown: 0 open leaks, 0 critical",
        "",
        "For the open questions: eidolon answer",
        "For all leaks: eidolon status",
    ]


def test_a_place_without_a_name_gives_no_warning(monkeypatch, capsys):
    argv = [
        "eidolon",
        "scan",
        "--email",
        "test@example.com",
        "--city",
        "Reno",
        "--state",
        "NV",
    ]
    monkeypatch.setattr("sys.argv", argv)
    monkeypatch.setattr("builtins.input", lambda q: "1" if "Number" in q else "y")
    cli.main()
    assert "no effect" not in capsys.readouterr().out


def test_the_options_load_without_the_sources():
    code = "import sys, eidolon.main as m; m.build_parser(); print(*sys.modules)"
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    loaded = done.stdout.split()
    assert "eidolon.main" in loaded
    assert not {"httpx", "pydantic", "eidolon.sources.registry"} & set(loaded)
