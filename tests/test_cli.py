"""The commands of the CLI."""

import re
import subprocess
import sys

import pytest

from eidolon import commands, fix
from eidolon import main as cli
from eidolon.core import people, repository
from eidolon.core.request import ScanRequest
from eidolon.core.state import ScanState
from eidolon.report import render
from tests.invented import scan_person


def _fixture(tmp_path):
    """Build the targets file and the options for commands.run."""
    out = tmp_path / "reports"
    targets = tmp_path / "targets.txt"
    targets.write_text(
        "# first target - comments and blank lines are skipped\n"
        "\n"
        "email:test@example.com\n"
        "phone:+14155550100\n"
        "name:John Smith;state:CA\n",
        encoding="utf-8",
    )
    args = cli.build_parser().parse_args(
        ["--targets-file", str(targets), "--max-concurrency", "2"]
        + ["--authorized-by", "op", "--reason", "test"]
    )
    return out, targets, args


def test_targets_file_writes_one_scan_per_target(tmp_path, monkeypatch):
    out, targets, args = _fixture(tmp_path)
    monkeypatch.setenv("RESULTS_OUTPUT_PATH", str(out))

    commands.run(args, cli.build_parser())

    everyone = people.everyone()
    assert len(everyone) == len(list(out.rglob("scan_*.json"))) == 3
    for person in everyone:
        assert "# Your Privacy Report" in render(repository.load(person.id))


def test_a_command_takes_the_id_or_the_name_of_a_person(capsys):
    with pytest.raises(
        SystemExit, match="there is no person yet: start asks who it is"
    ):
        fix.main(["report"])
    jane = scan_person(ScanRequest(name="Jane Doe", city="Reno", state="NV")).person
    fix.main(["report"])
    assert "# Your Privacy Report" in capsys.readouterr().out
    john = people.remember(ScanRequest(name="John Doe", state="CA")).id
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
    who = ["--authorized-by", "op", "--reason", "test"]
    name = ["--name", "Jane Quackenbush", "--city", "Albany", "--state", "NY"]
    monkeypatch.setattr("sys.argv", ["eidolon", "--email", "a@b.com", *name, *who])
    cli.main()
    out = capsys.readouterr().out
    assert len(out.splitlines()) <= 15
    assert "a@b.com: " in out and " 3 critical\n" in out
    assert "  3. Your password from EatStreet is public in plain text\n" in out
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


def test_missing_targets_file_exits_nonzero(tmp_path, monkeypatch, capsys):
    out, targets, args = _fixture(tmp_path)
    args.targets_file = str(tmp_path / "nope.txt")
    with pytest.raises(SystemExit) as exc:
        commands.run(args, cli.build_parser())
    assert "cannot read the targets file" in str(exc.value)


def test_a_wrong_line_stops_the_batch_before_it_starts(tmp_path, monkeypatch):
    out, targets, args = _fixture(tmp_path)
    monkeypatch.setattr(
        commands.batch, "run_batch", lambda *a: pytest.fail("it started")
    )
    targets.write_text("# people\nemail:test@example.com\nmail:a@b.com\n")
    with pytest.raises(SystemExit, match="line 3 of .*mail: Extra inputs"):
        commands.run(args, cli.build_parser())


def test_targets_file_rejects_single_target_flags(monkeypatch):
    """--targets-file is mutually exclusive with --email/--phone/--name/..."""
    import sys

    parser = cli.build_parser()
    auth = ["--authorized-by", "op", "--reason", "test"]
    args = parser.parse_args(
        ["--targets-file", "targets.txt", "--max-concurrency", "2", *auth]
    )
    assert args.targets_file == "targets.txt"
    assert args.max_concurrency == 2
    # normal flags still parse the single-target path
    args = parser.parse_args(["--email", "a@b.com", *auth])
    assert args.email == "a@b.com"
    assert args.targets_file is None
    # combining them is a dispatch-time error (the manual guard in main)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "eidolon",
            "--targets-file",
            "targets.txt",
            "--email",
            "a@b.com",
            "--authorized-by",
            "op",
            "--reason",
            "test",
        ],
    )
    with pytest.raises(SystemExit) as exc:
        cli.main()
    assert exc.value.code == 2


def test_a_place_without_a_name_gives_no_warning(monkeypatch, capsys):
    who = ["--authorized-by", "op", "--reason", "test"]
    argv = ["eidolon", "--email", "test@example.com", "--city", "Reno", "--state", "NV"]
    monkeypatch.setattr("sys.argv", [*argv, *who])
    cli.main()
    assert "no effect" not in capsys.readouterr().out


def test_the_options_load_without_the_sources():
    code = "import sys, eidolon.main as m; m.build_parser(); print(*sys.modules)"
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    loaded = done.stdout.split()
    assert "eidolon.main" in loaded
    assert not {"httpx", "pydantic", "eidolon.sources.registry"} & set(loaded)
