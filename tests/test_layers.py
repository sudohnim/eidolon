"""Which part of the package can import which. An import in a function counts too."""

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
#: each folder can import itself and these
MAY_IMPORT = {
    "core": set(),
    "sources": {"core"},
    "analysis": {"core"},
    "pipeline": {"core", "sources", "analysis"},
    "report": {"core", "sources", "analysis", "pipeline"},
}
#: REF-01 empties this list
WRONG_LAYER = {
    "core.registry",
    "core.runner",
}
#: REF-01, REF-02 and SPLIT empty this list
IN_A_CYCLE = {
    "core.batch",
    "core.runner",
    "pipeline.company",
    "pipeline.staff",
    "sources.apify",
    "sources.broker_scan",
    "sources.fastpeoplesearch",
    "sources.truepeoplesearch",
}


def _imports():
    paths = {
        ".".join(p.relative_to(ROOT).with_suffix("").parts).removesuffix(".__init__"): p
        for p in (ROOT / "eidolon").rglob("*.py")
    }
    found = {name: set() for name in paths}
    for name, path in paths.items():
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Import):
                found[name] |= {alias.name for alias in node.names}
            elif isinstance(node, ast.ImportFrom):
                whole = {f"{node.module}.{alias.name}" for alias in node.names}
                found[name] |= whole & paths.keys() or {node.module}
        found[name] &= paths.keys() - {name}
    return {
        name.removeprefix("eidolon."): {x.removeprefix("eidolon.") for x in used}
        for name, used in found.items()
    }


def test_each_part_imports_only_the_parts_below_it():
    wrong = {
        name
        for name, used in _imports().items()
        if (part := name.split(".")[0]) in MAY_IMPORT
        for other in used
        if other.split(".")[0] in MAY_IMPORT.keys() - MAY_IMPORT[part] - {part}
        or other.split(".")[0] in ("mcp", "main", "commands", "fix")
    }
    assert wrong == WRONG_LAYER


def test_no_module_imports_itself_through_another():
    used = _imports()

    def below(name):
        seen, todo = set(), [*used[name]]
        while todo:
            if (one := todo.pop()) not in seen:
                seen.add(one)
                todo += used[one]
        return seen

    assert {name for name in used if name in below(name)} == IN_A_CYCLE
