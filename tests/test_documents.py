"""Each command that a script or a document prints works."""

import re
import shlex
import subprocess
from pathlib import Path

from eidolon import main as cli

ROOT = Path(__file__).resolve().parents[1]
FILES = [ROOT / "README.md", *sorted((ROOT / "bin").glob("*.sh"))]


def _commands() -> list[str]:
    text = "\n".join(path.read_text() for path in FILES)
    return re.findall(r"(?:uv run eidolon|\./bin/run\.sh) (-[^#\n]+)", text)


def test_the_printed_commands_work():
    commands = _commands()
    assert len(commands) > 10
    for command in commands:
        for quote in "\"'":  # the end of the echo that prints the command
            if command.count(quote) % 2:
                command = command.rstrip(quote)
        words = shlex.split(command.rstrip("):`"))
        if "--help" not in words:
            cli._build_parser().parse_args(words)


def test_a_script_calls_no_old_program():
    for path in FILES[1:]:
        assert not re.search(
            "main\\.py|ollama|spiderfoot", path.read_text(), re.I
        ), path


def test_the_script_without_arguments_shows_the_usage():
    done = subprocess.run([ROOT / "bin" / "run.sh"], capture_output=True, text=True)
    assert done.returncode == 1 and "--authorized-by" in done.stdout
