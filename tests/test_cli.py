"""The commands of the CLI."""

import os
import subprocess
import sys
from argparse import Namespace

import pytest

os.environ["TEST_MODE"] = "true"
os.environ.setdefault("HIBP_API_KEY", "test")
os.environ.setdefault("APIFY_API_TOKEN", "test")
os.environ.setdefault("APIFY_ACTOR_ID", "test")

from eidolon import commands  # noqa: E402
from eidolon import fix  # noqa: E402
from eidolon import main as cli  # noqa: E402
from eidolon.core import repository  # noqa: E402
from eidolon.core.state import ScanState  # noqa: E402
from eidolon.report import render  # noqa: E402


def _fixture(tmp_path):
    """Build the targets file + a Namespace wired to _run_batch."""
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
    args = Namespace(
        targets_file=str(targets),
        max_concurrency=2,
        email=None,
        phone=None,
        name=None,
        city=None,
        state=None,
        zip=None,
        authorized_by="op",
        reason="test",
    )
    return out, targets, args


def test_targets_file_writes_one_scan_per_target(tmp_path, monkeypatch):
    out, targets, args = _fixture(tmp_path)
    monkeypatch.setenv("RESULTS_OUTPUT_PATH", str(out))

    commands._run_batch(args)

    scans = repository.list_scans()
    assert len({s.scan_id for s in scans}) == len(list(out.glob("*.json"))) == 3
    for scan in scans:
        assert "# Your Privacy Report" in render(repository.load(scan.scan_id))


def test_report_prints_the_newest_scan(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("RESULTS_OUTPUT_PATH", str(tmp_path))
    with pytest.raises(SystemExit, match="there is no scan"):
        fix.main(["report"])
    state = ScanState(run_id="r1")
    repository.save(state)
    fix.main(["report"])
    assert "# Your Privacy Report" in capsys.readouterr().out
    fix.main(["report", "r1", "--format", "json"])
    assert '"run_id": "r1"' in capsys.readouterr().out
    with pytest.raises(SystemExit, match="no scan 'nope'"):
        fix.main(["report", "nope"])


def test_only_a_locked_source_asks_for_a_key(capsys):
    commands._print_skipped(["name_search: SKIPPED. it needs a city or a state"])
    out = capsys.readouterr().out
    assert "THIS REPORT IS INCOMPLETE" in out and ".env" not in out


def test_missing_targets_file_exits_nonzero(tmp_path, monkeypatch, capsys):
    out, targets, args = _fixture(tmp_path)
    args.targets_file = str(tmp_path / "nope.txt")
    with pytest.raises(SystemExit) as exc:
        commands._run_batch(args)
    assert "cannot read the targets file" in str(exc.value)


def test_a_wrong_line_stops_the_batch_before_it_starts(tmp_path, monkeypatch):
    out, targets, args = _fixture(tmp_path)
    monkeypatch.setattr(
        commands.batch, "run_batch", lambda *a: pytest.fail("it started")
    )
    targets.write_text("# people\nemail:test@example.com\nmail:a@b.com\n")
    with pytest.raises(SystemExit, match="line 3 of .*mail: Extra inputs"):
        commands._run_batch(args)


def test_targets_file_rejects_single_target_flags(monkeypatch):
    """--targets-file is mutually exclusive with --email/--phone/--name/..."""
    import sys

    parser = cli._build_parser()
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
    code = "import sys, eidolon.main as m; m._build_parser(); print(*sys.modules)"
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    loaded = done.stdout.split()
    assert "eidolon.main" in loaded
    assert not {"httpx", "pydantic", "eidolon.core.registry"} & set(loaded)
