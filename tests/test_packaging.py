"""The package lists each library that it imports, and no other library."""

import ast
import re
import sys
import tomllib
from importlib.metadata import packages_distributions
from pathlib import Path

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


def test_each_tool_uses_the_python_of_the_package():
    text = (ROOT / "pyproject.toml").read_text() + (ROOT / "tox.ini").read_text()
    assert tomllib.loads((ROOT / "pyproject.toml").read_text())["project"][
        "requires-python"
    ].startswith(">=3.12")
    assert "3.11" not in text and "py311" not in text
