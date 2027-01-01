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
ALL = (
    "import json, os; from eidolon.mcp.server import mcp;"
    "own = mcp.settings.model_dump(exclude={'lifespan'});"
    "print(json.dumps([dict(os.environ), own]))"
)


def _start(cwd, home, ask=ASK):
    """The settings of a new process that starts in ``cwd``, as in Claude Desktop."""
    env = {"HOME": str(home), "PATH": os.environ["PATH"]}
    if (home / "clone").exists():
        env["PYTHONPATH"] = str(home / "clone")
    done = subprocess.run(
        [sys.executable, "-c", ask], cwd=cwd, env=env, capture_output=True, check=True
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


def test_a_foreign_env_file_changes_nothing(tmp_path):
    """The plugin starts in the folder that the user has open."""
    _installed(tmp_path)
    foreign, empty = tmp_path / "foreign", tmp_path / "empty"
    foreign.mkdir()
    empty.mkdir()
    others = ("SSL_CERT_FILE", "EIDOLON_PROXY_HIBP", "FASTMCP_DEPENDENCIES")
    names = (*config.VARIABLES, *others)
    (foreign / ".env").write_text("".join(f"{x}=x\n" for x in names))
    assert _start(foreign, tmp_path, ALL) == _start(empty, tmp_path, ALL)


def test_the_env_file_of_the_clone_comes_first(tmp_path):
    _installed(tmp_path)
    clone, home = tmp_path / "clone", tmp_path / ".eidolon"
    home.mkdir()
    (clone / ".env").write_text("RESULTS_OUTPUT_PATH=output/\nFEC_API_KEY=\n")
    (home / ".env").write_text("RESULTS_OUTPUT_PATH=other\nFEC_API_KEY=mine\n")
    assert _start("/", tmp_path) == [str(clone / "output"), "mine"]


def test_an_env_file_gives_only_the_variables_of_the_program(tmp_path):
    _installed(tmp_path)
    (tmp_path / ".eidolon").mkdir()
    (tmp_path / ".eidolon" / ".env").write_text(
        "EIDOLON_PROXY_HIBP=http://127.0.0.1:1\nSSL_CERT_FILE=/nothing\n"
    )
    env, _ = _start("/", tmp_path, ALL)
    assert env["EIDOLON_PROXY_HIBP"] and "SSL_CERT_FILE" not in env


def test_the_example_has_each_variable_with_its_default():
    text = (Path(__file__).parents[1] / ".env.example").read_text()
    listed = dict(re.findall(r"^([A-Z_]+)=(.*)$", text, re.M))
    assert set(listed) == set(config.VARIABLES)
    own = {"RESULTS_OUTPUT_PATH", "EIDOLON_USER_AGENT"}  # the comment has it
    for name in set(listed) - own:
        assert listed[name] == config.VARIABLES[name].default, name
