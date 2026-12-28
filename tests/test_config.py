"""The variables of the program and the files that they come from."""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

from eidolon import config

ASK = (
    "import json; from eidolon import config;"
    "print(json.dumps([config.get('RESULTS_OUTPUT_PATH'), config.get('FEC_API_KEY')]))"
)


def _start(cwd, home):
    """The settings of a new process that starts in ``cwd``, as in Claude Desktop."""
    env = {"HOME": str(home), "PATH": os.environ["PATH"]}
    if (home / "clone").exists():
        env["PYTHONPATH"] = str(home / "clone")
    done = subprocess.run(
        [sys.executable, "-c", ASK], cwd=cwd, env=env, capture_output=True, check=True
    )
    return json.loads(done.stdout)


def _installed(home):
    """The package without the ``.env`` of this clone."""
    (home / "clone").mkdir()
    (home / "clone" / "eidolon").symlink_to(os.path.abspath("eidolon"))


def test_a_server_from_the_root_folder_uses_the_home_folder(tmp_path):
    _installed(tmp_path)
    home = tmp_path / ".eidolon"
    assert _start("/", tmp_path) == [str(home / "output"), ""]
    home.mkdir()
    (home / ".env").write_text("FEC_API_KEY=mine\nRESULTS_OUTPUT_PATH=scans/\n")
    assert _start("/", tmp_path) == [str(home / "scans"), "mine"]


def test_the_env_file_of_the_working_folder_comes_first(tmp_path):
    _installed(tmp_path)
    work, home = tmp_path / "work", tmp_path / ".eidolon"
    work.mkdir()
    home.mkdir()
    (work / ".env").write_text("RESULTS_OUTPUT_PATH=output/\nFEC_API_KEY=\n")
    (home / ".env").write_text("RESULTS_OUTPUT_PATH=other\nFEC_API_KEY=mine\n")
    assert _start(work, tmp_path) == [str(work / "output"), "mine"]


def test_the_example_has_each_variable_with_its_default():
    text = (Path(__file__).parents[1] / ".env.example").read_text()
    listed = dict(re.findall(r"^([A-Z_]+)=(.*)$", text, re.M))
    assert set(listed) == set(config.VARIABLES)
    own = {"RESULTS_OUTPUT_PATH", "EIDOLON_USER_AGENT"}  # the comment has it
    for name in set(listed) - own:
        assert listed[name] == config.VARIABLES[name].default, name
