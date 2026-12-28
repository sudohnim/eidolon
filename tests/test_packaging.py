"""The package lists each library that it imports, and no other library."""

import ast
import importlib
import inspect
import json
import pkgutil
import re
import runpy
import ssl
import subprocess
import sys
import tomllib
from importlib.metadata import packages_distributions
from pathlib import Path

import pytest

import eidolon
from eidolon import config

ROOT = Path(__file__).resolve().parents[1]
#: a scan starts these as programs
PROGRAMS = {"ghunt"}


def _imports() -> set[str]:
    names = set()
    for path in (ROOT / "eidolon").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Import):
                names |= {alias.name.partition(".")[0] for alias in node.names}
            elif isinstance(node, ast.ImportFrom) and node.module:
                names.add(node.module.partition(".")[0])
    return names - set(sys.stdlib_module_names) - {"eidolon"}


def test_the_dependencies_are_the_imports():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    listed = {re.split(r"[<>=\[]", d)[0] for d in project["dependencies"]}
    owners = packages_distributions()
    found = {owners[name][0].lower().replace("_", "-") for name in _imports()}
    assert listed == found | PROGRAMS


def test_each_module_loads():
    for module in pkgutil.walk_packages(eidolon.__path__, "eidolon."):
        importlib.import_module(module.name)


def test_each_import_inside_of_a_function_exists():
    for path in (ROOT / "eidolon").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.ImportFrom) and node.module.startswith("eidolon"):
                module = importlib.import_module(node.module)
                for name in (alias.name for alias in node.names):
                    if not hasattr(module, name):
                        importlib.import_module(f"{node.module}.{name}")


def test_each_tool_uses_the_python_of_the_package():
    text = (ROOT / "pyproject.toml").read_text()
    assert tomllib.loads((ROOT / "pyproject.toml").read_text())["project"][
        "requires-python"
    ].startswith(">=3.12")
    assert "3.11" not in text and "py311" not in text


@pytest.mark.parametrize("answer, ran", [("", False), ("n\n", False), ("y\n", True)])
def test_setup_installs_uv_only_after_a_yes(tmp_path, answer, ran):
    curl = tmp_path / "curl"
    curl.write_text(f"#!/bin/sh\ntouch {tmp_path}/called\n")
    curl.chmod(0o755)
    env = {"PATH": f"{tmp_path}:/usr/bin:/bin", "HOME": str(tmp_path)}
    command = ["/bin/bash", str(ROOT / "bin/setup.sh")]
    done = subprocess.run(
        command, env=env, input=answer, text=True, capture_output=True
    )
    assert done.returncode == 1 and "uv is necessary" in done.stdout
    assert (tmp_path / "called").exists() == ran


def test_each_image_has_a_fixed_version():
    stages: set[str] = set()
    for line in re.findall("^FROM (.+)$", (ROOT / "Dockerfile").read_text(), re.M):
        image, _, stage = line.partition(" AS ")
        assert image in stages or "@sha256:" in image
        stages.add(stage)
    for script in (ROOT / "bin").glob("*.sh"):
        for line in re.findall("docker run .*", script.read_text()):
            assert "--pull never" in line, script.name


def test_the_patches_of_ghunt_apply():
    patches = runpy.run_path(str(ROOT / "bin/patch-ghunt.py"))["PATCHES"]
    for path, old, new, description in patches:
        source = path.read_text()
        assert old in source or new in source, description
        compile(source.replace(old, new), path, "exec")


def test_the_patch_of_maigret_applies(monkeypatch):
    from maigret import checking

    from eidolon.sources.maigret import _share_tls_context

    monkeypatch.setattr(checking, "ssl", ssl)
    assert "ssl.create_default_context()" in inspect.getsource(checking)
    _share_tls_context()
    assert checking.ssl.create_default_context() is (
        checking.ssl.create_default_context()
    )
    assert ssl.create_default_context() is not ssl.create_default_context()


def test_the_entry_of_the_registry_agrees_with_the_code():
    server = json.loads((ROOT / "server.json").read_text())
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    [package] = server["packages"]
    assert package["identifier"] == project["name"] and project["name"] in (
        project["scripts"]
    )
    assert server["version"] == package["version"] == project["version"]
    listed = {v["name"]: v["description"] for v in package["environmentVariables"]}
    assert listed == {
        k: f"{v.opens}. {v.plan}: {v.url}" for k, v in config.SOURCE_KEYS.items()
    }
    # PyPI shows the readme, and the registry looks for this line in it
    assert f"mcp-name: {server['name']}" in (ROOT / "README.md").read_text()
