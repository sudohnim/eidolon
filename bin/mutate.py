#!/usr/bin/env python3
"""Put small errors into copies of the code, and list those that no test finds.

uv run bin/mutate.py pipeline/leaks/brokers.py pipeline/closing.py --count 20
"""

import argparse
import ast
import os
import random
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from queue import Queue

ROOT = Path(__file__).resolve().parents[1]
COPIES = 5
OPPOSITE = {
    ast.Lt: ast.GtE,
    ast.GtE: ast.Lt,
    ast.Gt: ast.LtE,
    ast.LtE: ast.Gt,
    ast.Eq: ast.NotEq,
    ast.NotEq: ast.Eq,
    ast.In: ast.NotIn,
    ast.NotIn: ast.In,
    ast.Is: ast.IsNot,
    ast.IsNot: ast.Is,
}


def places(tree: ast.AST) -> list[ast.Compare | ast.BoolOp | ast.If]:
    return [
        n for n in ast.walk(tree) if isinstance(n, ast.Compare | ast.BoolOp | ast.If)
    ]


def with_error(source: str, number: int) -> tuple[str, int, str]:
    """The code with one error, its line, and what the error is."""
    tree = ast.parse(source)
    node = places(tree)[number]
    if isinstance(node, ast.Compare):
        what, node.ops[0] = "opposite", OPPOSITE[type(node.ops[0])]()
    elif isinstance(node, ast.BoolOp):
        what = "and/or"
        node.op = ast.Or() if isinstance(node.op, ast.And) else ast.And()
    else:
        what, node.test = "never", ast.Constant(False)
    return ast.unparse(tree), node.lineno, what


def tests_for(module: str) -> list[str]:
    """All test files. Those that name the module come first."""
    name = Path(module).stem
    files = sorted(ROOT.glob("tests/test_*.py"))
    files.sort(key=lambda path: name not in path.read_text())
    return [str(path.relative_to(ROOT)) for path in files]


def failed_test(copy: Path, tests: list[str]) -> str:
    """The first test that fails, or an empty text."""
    env = os.environ | {"PYTHONPATH": str(copy), "PYTHONDONTWRITEBYTECODE": "1"}
    command = [sys.executable, "-m", "pytest", "-xq", "-p", "no:cacheprovider", *tests]
    try:
        run = subprocess.run(
            command, cwd=copy, env=env, capture_output=True, text=True, timeout=300
        )
    except subprocess.TimeoutExpired:
        return "a test that does not end"
    lines = [x for x in run.stdout.splitlines() if x.startswith(("FAILED", "ERROR "))]
    return "" if run.returncode == 0 else (lines or [run.stdout[-300:]])[0]


def copies(folder: Path) -> Iterator[Path]:
    files = subprocess.run(
        ["git", "ls-files", "-co", "--exclude-standard", "-z"],
        cwd=ROOT,
        capture_output=True,
        check=True,
    ).stdout.split(b"\0")
    there = [f.decode() for f in files if f and (ROOT / f.decode()).is_file()]
    for number in range(COPIES):
        copy = folder / str(number)
        for name in there:
            (copy / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / name, copy / name)
        yield copy


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("modules", nargs="+", help="such as pipeline/leaks/brokers.py")
    parser.add_argument("--count", type=int, default=10, help="errors in each module")
    parser.add_argument("--seed", type=int, default=1, help="chooses the errors")
    args = parser.parse_args()
    sources = {m: (ROOT / "eidolon" / m).read_text() for m in args.modules}
    chosen = random.Random(args.seed)
    jobs = []
    for module, source in sources.items():
        numbers = range(len(places(ast.parse(source))))
        some = chosen.sample(numbers, min(args.count, len(numbers)))
        jobs += [(module, number) for number in sorted(some)]

    with tempfile.TemporaryDirectory() as folder:
        free: Queue[Path] = Queue()
        for copy in copies(Path(folder)):
            free.put(copy)

        def run(job: tuple[str, int]) -> tuple[str, int, str, str]:
            module, number = job
            text, line, what = with_error(sources[module], number)
            copy = free.get()
            (copy / "eidolon" / module).write_text(text)
            failed = failed_test(copy, tests_for(module))
            (copy / "eidolon" / module).write_text(sources[module])
            free.put(copy)
            return module, line, what, failed

        copy = free.get()
        if failed := failed_test(copy, ["tests"]):
            sys.exit(f"the tests fail without an error: {failed}")
        free.put(copy)
        found = dict.fromkeys(sources, 0)
        with ThreadPoolExecutor(COPIES) as pool:
            for module, line, what, failed in pool.map(run, jobs):
                found[module] += bool(failed)
                if not failed:
                    code = sources[module].splitlines()[line - 1].strip()
                    print(f"not found: eidolon/{module}:{line} {what}: {code}")
    for module, number in found.items():
        print(f"{module}: {number} of {sum(j[0] == module for j in jobs)} found")


if __name__ == "__main__":
    main()
