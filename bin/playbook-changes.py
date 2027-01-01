"""Mark each change of a playbook that needs the review of two people.

python bin/playbook-changes.py <the commit before the change>
"""

import re
import subprocess
import sys
import tomllib

from eidolon.core.playbooks import SITES, Playbook, read
from eidolon.utils import PROJECT_ROOT

#: where the data of a person goes, and which data
WATCHED = (
    *("optout", "search", "write_to", "domains", "covers", "mail_from", "needs"),
    "steps_of",
)


def risky(old: Playbook | None, new: Playbook) -> list[str]:
    """The fields that changed, and the links that a step did not have before."""
    if not old:
        return ["new playbook"]
    fields = [x for x in WATCHED if getattr(old, x) != getattr(new, x)]
    before, after = (set(re.findall(r"\S+://\S+", x.steps)) for x in (old, new))
    return fields + ["links in the steps"] * bool(after - before)


def _git(*args: str) -> str:
    command = ["git", "-C", str(PROJECT_ROOT), *args]
    return subprocess.run(command, capture_output=True, text=True, check=True).stdout


def _old(text: str) -> Playbook:
    """The file as it was: an older format can break a rule of today."""
    _, head, steps = text.split("+++\n", 2)
    return Playbook.model_construct(**tomllib.loads(head), steps=steps.strip())


def main(base: str) -> None:
    folder = SITES.relative_to(PROJECT_ROOT).as_posix()
    was = set(_git("ls-tree", "--name-only", base, f"{folder}/").splitlines())
    for file in sorted(SITES.glob("*.md")):
        path = f"{folder}/{file.name}"
        if file.name == "README.md":
            continue
        old = _old(_git("show", f"{base}:{path}")) if path in was else None
        if found := risky(old, read(file.read_text())):
            text = f"two people must review this change: {', '.join(found)}"
            print(f"::warning file={path}::{text}")


if __name__ == "__main__":
    main(sys.argv[1])
