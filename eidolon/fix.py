"""The commands for a finished scan: fix, verify and report.

No change happens without the answer "a" or "o" of the user to that change.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import webbrowser
from collections.abc import Callable
from typing import Literal

from eidolon.core import repository, runner
from eidolon.core.authorization import Authorization
from eidolon.core.state import Action, LeakPath, ScanState
from eidolon.pipeline.closing import due, path_line, safe_link, undecided
from eidolon.report.sanitize import sanitize_inline


def _ask(question: str, answers: str) -> str:
    while True:
        try:
            answer = input(f"{question} ").strip().lower()[:1]
        except EOFError:
            return "q"
        if answer and answer in answers + "q":
            return answer


def _github(action: Action) -> bool:
    """Clear the fields with the GitHub login of the user."""
    fields = [x for name in action.github for x in ("-f", f"{name}=")]
    try:
        done = subprocess.run(
            ["gh", "api", "-X", "PATCH", "/user", "--silent", *fields],
            capture_output=True,
            text=True,
        )
    except OSError:
        print("  The GitHub program gh is not installed.")
        return False
    if done.returncode:
        print(f"  GitHub refused it: {sanitize_inline(done.stderr)[:200]}")
        print("  To give gh the permission: gh auth refresh -s user")
    return not done.returncode


def _github_login() -> str:
    try:
        command = ["gh", "api", "/user", "--jq", ".login"]
        return subprocess.run(command, capture_output=True, text=True).stdout.strip()
    except OSError:
        return ""


def _do(action: Action) -> str:
    """Do one change with the user. Returns done, skipped, later or quit."""
    print(f"\n{sanitize_inline(action.title)}  (breaks {len(action.paths)})")
    if action.how:
        print(f"  {sanitize_inline(action.how)}.")
    if action.url:
        print(f"  {action.url}")
    options, keys = "[d]one  [s]kip, find another way  [l]ater  [q]uit", "dsl"
    if safe_link(action.url):
        options, keys = "[o]pen the page  " + options, keys + "o"
    # the login must be the one of the page in the report
    if action.github and _github_login().lower() == _owner(action.url):
        print(f"  The tool can clear these GitHub fields: {', '.join(action.github)}.")
        options, keys = "[a]pply it now  " + options, keys + "a"
    while True:
        answer = _ask(f"  {options}:", keys)
        if answer == "o":
            webbrowser.open(action.url)
        elif answer != "a" or _github(action):
            names = {"a": "done", "d": "done", "s": "skipped", "l": "later"}
            return names.get(answer, "quit")


def _owner(url: str) -> str:
    return url.rstrip("/").rpartition("/")[2].lower()


def _decide(state: ScanState) -> ScanState:
    """Ask about the pages that can be about another person."""
    answers: dict[str, list[str]] = {"y": [], "n": []}
    if pages := undecided(state):
        print(f"{len(pages)} pages can be about you, or about another person.")
    for step, value in pages:
        print(f"\n{sanitize_inline(step.label)}: {sanitize_inline(value)}")
        answer = _ask("  Is this you? [y]es  [n]o  [l]ater  [q]uit:", "ynl")
        if answer == "q":
            break
        answers.setdefault(answer, []).append(value)
    if answers["y"] or answers["n"]:
        return runner.decide(state, answers["y"], answers["n"])
    return state


def _fix(state: ScanState) -> None:
    state = _decide(state)
    seen: set[str] = set()
    while action := next(
        (a for a in state.actions if a.status == "open" and a.id not in seen), None
    ):
        seen.add(action.id)
        result = _do(action)
        if result == "quit":
            break
        if result != "later":
            state = runner.mark_action(state, action.id, result)
    _print(state)


def _print(state: ScanState) -> None:
    def show(title: str, keep: Callable[[LeakPath], bool]) -> None:
        if lines := [sanitize_inline(path_line(p)) for p in state.paths if keep(p)]:
            print(f"\n{title}: {len(lines)}")
            print("\n".join(f"  {line}" for line in lines[:20]))
            if len(lines) > 20:
                print(f"  {len(lines) - 20} more in the report")

    if state.warning:
        print(f"\n{state.warning}")
    show("CLOSED", lambda p: p.status == "closed")
    show("OPEN", lambda p: p.status == "open" and p.fixable)
    show("OPEN, no change closes it", lambda p: p.status == "open" and not p.fixable)
    show("NOT CHECKED, a source did not answer", lambda p: p.status == "unchecked")
    show("NOT DECIDED, is this you?", lambda p: p.status == "undecided")
    if waits := [a.check_on for a in state.actions if a.status == "done"]:
        print(f"\nTo prove the changes, run 'eidolon verify' on {min(waits)} or later.")


def _newest() -> str:
    for ref in repository.list_scans():
        if repository.load_scan_state(ref.scan_id).get("hide"):
            return ref.scan_id
    sys.exit("Error: no scan has a plan. Scan with --hide first.")


def _report(scan_id: str | None, fmt: Literal["md", "technical", "json"]) -> None:
    from eidolon.report import render

    scans = repository.list_scans()
    if not scan_id and not scans:
        sys.exit("Error: there is no scan.")
    try:
        state = repository.load(scan_id or scans[0].scan_id)
    except FileNotFoundError as e:
        sys.exit(f"Error: {e}")
    print(state.model_dump_json(indent=2) if fmt == "json" else render(state, fmt))


def main(argv: list[str]) -> None:
    parser = argparse.ArgumentParser(prog="eidolon")
    commands = parser.add_subparsers(dest="command", required=True)
    for name, text in (
        ("fix", "Go through the plan of a scan, one change at a time"),
        ("verify", "Scan again, and show which paths are closed"),
        ("report", "Print the report of a scan"),
    ):
        command = commands.add_parser(name, help=text, description=text)
        newest = "the newest scan" + (" with a plan" if name != "report" else "")
        command.add_argument("scan_id", nargs="?", help=f"Default: {newest}")
        if name == "report":
            command.add_argument(
                "--format", choices=("md", "technical", "json"), default="md"
            )
    for flag in ("--authorized-by", "--reason"):
        commands.choices["verify"].add_argument(flag, help="Default: as in that scan")
    commands.choices["verify"].add_argument(
        "--due",
        action="store_true",
        help="Scan only if a change is old enough to check. Use it in a daily job",
    )
    args = parser.parse_args(argv)
    if args.command == "report":
        return _report(args.scan_id, args.format)
    scan_id = args.scan_id or _newest()
    try:
        state = repository.load(scan_id)
        if not state.hide:
            sys.exit("Error: this scan has no plan. Scan with --hide first.")
        if args.command == "fix":
            return _fix(state)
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
