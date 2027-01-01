"""The commands for a finished scan: fix, undo, verify, report and delete.

No change happens without the answer "a" or "o" of the user to that change.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import webbrowser
from datetime import date, timedelta
from pathlib import Path
from typing import Literal

from eidolon import optout
from eidolon.app import optouts, runner
from eidolon.core import repository, subjects
from eidolon.core.authorization import Authorization
from eidolon.core.leaks import Leak, LeakFix, progress
from eidolon.core.optout import numbers
from eidolon.core.playbooks import mail_filters
from eidolon.core.state import ScanState
from eidolon.core.streets import hider
from eidolon.pipeline.closing import due, safe_link
from eidolon.pipeline.leaks.common import listed
from eidolon.pipeline.leaks.profiles import GITHUB, facet_text
from eidolon.report.sanitize import sanitize_inline
from eidolon.utils import counted


def _ask(question: str, answers: str) -> str:
    while True:
        try:
            answer = input(f"{question} ").strip().lower()[:1]
        except EOFError:
            return "q"
        if answer and answer in answers + "q":
            return answer


def _gh(*args: str) -> subprocess.CompletedProcess[str]:
    """Call the GitHub API with the login of the user. Raises OSError without gh."""
    return subprocess.run(["gh", "api", *args], capture_output=True, text=True)


def _undo_file(login: str) -> Path:
    return repository.output_dir() / "undo" / f"github-{login.lower()}.json"


def _github(fields: list[str]) -> bool:
    """Clear the fields with the GitHub login of the user, and keep the old values."""
    try:
        old = json.loads(_gh("/user").stdout)
        path = _undo_file(old["login"])
        first = json.loads(path.read_text()) if path.exists() else {}
        # the oldest value is the one of the user
        kept = {name: old.get(name) or "" for name in fields} | first
        repository.write(path, json.dumps(kept, indent=2))
    except (OSError, ValueError, KeyError):
        print("  The old values could not be saved, so nothing changed.")
        return False
    if done := _set_github(dict.fromkeys(fields, "")):
        print("  To get the old values back: eidolon undo")
    return done


def _set_github(values: dict[str, str]) -> bool:
    fields = [x for name, value in values.items() for x in ("-f", f"{name}={value}")]
    done = _gh("-X", "PATCH", "/user", "--silent", *fields)
    if done.returncode:
        print(f"  GitHub refused it: {sanitize_inline(done.stderr)[:200]}")
        print("  To give gh the permission: gh auth refresh -s user")
    return not done.returncode


def _undo() -> None:
    """Write the saved values of the GitHub profile again."""
    if not (login := _github_login()):
        sys.exit("Error: gh has no GitHub login.")
    path = _undo_file(login)
    if not path.exists():
        sys.exit(f"Error: there is no change of {login} to undo.")
    values = json.loads(path.read_text())
    for name, value in values.items():
        print(f"{name}: {sanitize_inline(value) or '(empty)'}")
    if _ask("Write these values to your GitHub profile? [y]es [n]o:", "yn") == "y":
        if _set_github(values):
            path.unlink()
            print("Your GitHub profile has the old values again.")


def _github_login() -> str:
    try:
        return _gh("/user", "--jq", ".login").stdout.strip()
    except OSError:
        return ""


def _leaks(state: ScanState) -> list[Leak]:
    """The leaks as the user sees them, without a street."""
    hide = hider(state)
    return [Leak.model_validate(hide(x.model_dump())) for x in state.leaks]


def _show(leak: Leak) -> None:
    print(f"\n{sanitize_inline(leak.leak)}.")
    if leak.harm:
        print(f"  {sanitize_inline(leak.harm)}.")
    for proof in leak.proof:
        print(f"  - {sanitize_inline(proof.text)}{f': {proof.url}' * bool(proof.url)}")


def _do(leak: Leak) -> str:
    """Do one change with the user. Returns the new status, later or quit."""
    _show(leak)
    fix = leak.fix
    print(f"  FIX: {sanitize_inline(fix.title)}.")
    if fix.how:
        print(f"  {sanitize_inline(fix.how)}.")
    page = str(fix.inputs.get("form") or fix.inputs.get("page") or "")
    for name, value in fix.inputs.items():
        if isinstance(value, list) and name not in ("facts", "github"):
            print("\n".join(f"  {sanitize_inline(x)}" for x in value))
    options, keys = "[d]one  [n]ot wanted  [l]ater  [q]uit", "dnl"
    if leak.status != "open":
        print(f"  You said: {_TITLES[leak.status].lower()}.")
        options, keys = "[r]eopen  " + options, keys + "r"
    if safe_link(page):
        print(f"  {page}")
        options, keys = "[o]pen the page  " + options, keys + "o"
    # the login must be the one of the page in the report
    fields = fix.inputs.get("github") or []
    owner = _owner(str(fix.inputs.get("page")))
    if isinstance(fields, list) and fields and _github_login().lower() == owner:
        print(f"  The tool can clear these GitHub fields: {', '.join(fields)}.")
        options, keys = "[a]pply it now  " + options, keys + "a"
    while True:
        answer = _ask(f"  {options}:", keys)
        if answer == "o":
            webbrowser.open(page)
        elif answer == "a":
            if not _github(list(fields)):
                continue
            if not (rest := _not_cleared(fix)):
                return "done"
            print(f"  Still on the page: {rest}. Remove it by hand.")
            options = options.replace("[a]pply it now  ", "")
            keys = keys.replace("a", "")
        else:
            names = {"d": "done", "n": "accepted", "r": "open", "l": "later"}
            return names.get(answer, "quit")


def _not_cleared(fix: LeakFix) -> str:
    """The facts of the page that are not in a GitHub field."""
    facts = [str(x).partition(": ") for x in fix.inputs.get("facts") or []]
    return listed(facet_text(k, shown) for k, _, shown in facts if k not in GITHUB)


def _owner(url: str) -> str:
    return url.rstrip("/").rpartition("/")[2].lower()


def _numbers(count: int) -> list[int] | None:
    """The answer of the user to a numbered list. None: no answer now."""
    question = "  Which are about you? Numbers, [n]one, [l]ater or [q]uit: "
    while True:
        try:
            said = input(question).strip().lower().replace(",", " ")
        except EOFError:
            return None
        if said[:1] in ("l", "q"):
            return None
        if said[:1] == "n":
            return []
        numbers = [int(x) for x in said.split() if x.isdecimal()]
        if numbers and all(1 <= x <= count for x in numbers):
            return numbers


def _decide(state: ScanState) -> ScanState:
    """Ask about the results that can be about another person."""
    mine: list[str] = []
    others: list[str] = []
    for leak in [x for x in _leaks(state) if x.status == "undecided"]:
        _show(leak)
        values = list(leak.fix.inputs.get("values") or [])
        if len(values) < 2:
            said = _ask("  Is this about you? [y]es  [n]o  [l]ater  [q]uit:", "ynl")
            if said == "q":
                break
            {"y": mine, "n": others}.get(said, []).extend(values)
            continue
        for number, value in enumerate(values, 1):
            print(f"  {number}. {sanitize_inline(value)}")
        numbers = _numbers(len(values))
        # the pages that the user did not name stay open
        mine += [values[x - 1] for x in numbers or []]
        others += values if numbers == [] else []
    return runner.decide(state, mine, others) if mine or others else state


def _fix(state: ScanState, answered: bool = False) -> None:
    """``answered``: go also through the leaks that have an answer."""
    state = _decide(state)
    seen: set[str] = set()
    ask = {"open", "done", "accepted"} if answered else {"open"}
    while leak := next(
        (x for x in _leaks(state) if x.status in ask and x.id not in seen), None
    ):
        seen.add(leak.id)
        result = _do(leak)
        if result == "quit":
            break
        if result != "later":
            state = runner.answer(state, [leak.id], result)
    _print(state)


_TITLES = {
    "closed": "CLOSED",
    "open": "OPEN",
    "undecided": "NOT DECIDED, is this about you?",
    "unchecked": "NOT CHECKED, a source did not answer",
    "done": "DONE, a new scan must prove it",
    "accepted": "NOT WANTED",
}


def _print(state: ScanState) -> None:
    leaks = _leaks(state)
    for status, title in _TITLES.items():
        if found := [x for x in leaks if x.status == status]:
            print(f"\n{title}: {len(found)}")
            for leak in found:
                back = " (it is back)" * leak.back
                print(f"  {sanitize_inline(leak.leak)}{back}")
    if pages := numbers(subjects.requests_of(state)):
        shown = ", ".join(f"{count} {word}" for word, count in pages.items())
        print(f"\nPAGES ON PEOPLE-SEARCH SITES: {shown}")
        print(f"  Run 'eidolon optout {state.run_id}' for the next step.")
    print(f"\n{progress(state.leaks)}.")
    if waits := [x.check_on for x in state.leaks if x.status == "done" and x.check_on]:
        print(f"\nTo prove the changes, run 'eidolon verify' on {min(waits)} or later.")


def _newest() -> str:
    """The newest scan of a person, if there are scans of one person only."""
    newest: dict[str, repository.ScanRef] = {}
    owners = {x: s.id for s in subjects.everyone() for x in s.scans}
    for ref in repository.list_scans():
        if repository.is_personal(repository.load_scan_state(ref.scan_id)):
            newest.setdefault(owners.get(ref.scan_id, ref.identifier), ref)
    if not newest:
        sys.exit("Error: there is no scan of a person.")
    if len(newest) > 1:
        rows = [f"  {r.scan_id}  {r.identifier}, {r.date}" for r in newest.values()]
        sys.exit(
            "\n".join(["Error: name the scan, more than one person has one:", *rows])
        )
    return next(iter(newest.values())).scan_id


def _report(scan_id: str | None, fmt: Literal["md", "json"]) -> None:
    from eidolon.report import render

    for ref in [] if scan_id else repository.list_scans():
        if repository.is_personal(repository.load_scan_state(ref.scan_id)):
            scan_id = ref.scan_id
            break
    if not scan_id:
        sys.exit("Error: there is no scan.")
    try:
        state = repository.load(scan_id)
    except (FileNotFoundError, ValueError) as e:
        sys.exit(f"Error: {e}")
    if fmt == "json":
        shown = hider(state)(state.model_dump(mode="json"))
        return print(json.dumps(shown, indent=2, ensure_ascii=False))
    print(render(state))


def _delete(args: argparse.Namespace) -> None:
    if args.older_than is not None and args.older_than < 1:
        sys.exit("Error: --older-than needs 1 day or more.")
    if args.older_than is not None:
        last = f"{date.today() - timedelta(days=args.older_than)}"
        gone = {s.scan_id for s in repository.list_scans() if s.date < last}
    else:
        gone = {args.scan_id} if repository.scan_path(args.scan_id) else set()
        if gone and args.person:
            gone = subjects.scans_of(args.scan_id)
    if not gone:
        sys.exit("Error: there is no such scan.")
    for ref in repository.list_scans():
        if ref.scan_id in gone:
            print(f"  {ref.scan_id}  {sanitize_inline(ref.identifier)}, {ref.date}")
    scans = counted(len(gone), "scan")
    question = f"Delete {scans} for good? [y]es [n]o:"
    if args.yes or _ask(question, "yn") == "y":
        subjects.forget(gone)
        print(f"Deleted: {scans}. The audit log still names the targets.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="eidolon")
    commands = parser.add_subparsers(dest="command", required=True)
    for name, text in (
        ("fix", "Go through the leaks of a scan, one at a time"),
        ("optout", "Leave the people-search sites, one step at a time"),
        ("verify", "Scan again, and show which leaks are closed"),
        ("report", "Print the report of a scan"),
        ("undo", "Write the old values of your GitHub profile again"),
    ):
        command = commands.add_parser(name, help=text, description=text)
        if name == "undo":
            continue
        newest = "the newest scan" + (" of a person" if name != "report" else "")
        command.add_argument("scan_id", nargs="?", help=f"Default: {newest}")
        if name == "report":
            command.add_argument("--format", choices=("md", "json"), default="md")
    commands.choices["fix"].add_argument(
        "--all", action="store_true", help="Also change the answers that you gave"
    )
    only = commands.choices["optout"].add_mutually_exclusive_group()
    only.add_argument(
        "--due",
        action="store_true",
        help="Only show what is left. Use it in a daily job",
    )
    only.add_argument(
        "--results",
        action="store_true",
        help="Print the sites, results and dates as CSV, without personal data",
    )
    text = "Print the Gmail filters that forward only the mail of the sites"
    filters = commands.add_parser("mail-filter", help=text, description=text)
    filters.add_argument("--to", required=True, help="The mailbox for the opt-outs")
    delete = commands.add_parser("delete", help="Delete the data of scans")
    which = delete.add_mutually_exclusive_group(required=True)
    which.add_argument("scan_id", nargs="?", help="The scan to delete")
    which.add_argument(
        "--older-than", type=int, metavar="DAYS", help="Delete all scans of this age"
    )
    delete.add_argument(
        "--person",
        action="store_true",
        help="Delete all scans of this person, and what you said about them",
    )
    delete.add_argument("--yes", action="store_true", help="Do not ask")
    for flag in ("--authorized-by", "--reason"):
        commands.choices["verify"].add_argument(flag, help="Default: as in that scan")
    commands.choices["verify"].add_argument(
        "--due",
        action="store_true",
        help="Scan only if a change is old enough to check. Use it in a daily job",
    )
    return parser


def main(argv: list[str]) -> None:
    args = build_parser().parse_args(argv)
    if args.command == "delete":
        return _delete(args)
    if args.command == "mail-filter":
        try:
            return print(mail_filters(args.to), end="")
        except ValueError as e:
            sys.exit(f"Error: {e}")
    if args.command == "undo":
        return _undo()
    if args.command == "report":
        return _report(args.scan_id, args.format)
    scan_id = args.scan_id or _newest()
    try:
        state = runner.plan_of(scan_id)
        if args.command == "fix":
            return _fix(state, args.all)
        if args.command == "optout" and args.results:
            return print(optout.results(state), end="")
        if args.command == "optout":
            if args.due:
                return print(optouts.status(state))
            return optout.run(state, _ask)
        if args.due and not due(state):
            print("No change is due for a check.")
            return
        old = state.authorization or Authorization.unattested()
        operator = args.authorized_by or old.operator
        auth = Authorization(operator=operator, reason=args.reason or old.reason)
        result = runner.verify_scan(scan_id, auth)
    except (FileNotFoundError, ValueError) as e:
        sys.exit(f"Error: {e}")
    _print(repository.load(result.scan_id))
    for source in result.failed_sources:
        print(f"[FAILED] {source}")
    print(f"\nFor the report: eidolon report {result.scan_id}")
