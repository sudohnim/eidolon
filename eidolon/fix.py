"""The commands for a person: start, fix, optout, undo, verify, report and delete.

No change happens without the answer "a" or "o" of the user to that change.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import subprocess
import sys
import webbrowser
from datetime import datetime, timedelta, timezone
from functools import partial

from pydantic import ValidationError

from eidolon import optout, terminal
from eidolon.app import optouts, runner
from eidolon.core import people, repository
from eidolon.core.details import Details
from eidolon.core.leaks import Leak, LeakFix, progress
from eidolon.core.optout import numbers
from eidolon.core.playbooks import mail_filters
from eidolon.core.request import problems
from eidolon.core.state import ScanState
from eidolon.core.streets import hider
from eidolon.mcp import dialog, questions
from eidolon.pipeline.closing import due, safe_link
from eidolon.pipeline.leaks.common import listed
from eidolon.pipeline.leaks.profiles import GITHUB, facet_text
from eidolon.report.sanitize import sanitize_inline
from eidolon.utils import counted


def _ask(question: str, answers: str, old: str = "") -> str:
    while True:
        try:
            answer = input(f"{question} ").strip().lower()[:1] or old
        except EOFError:
            return "q"
        if answer and answer in answers + "q":
            return answer


def consent(one: people.Person) -> people.Consent:
    """What the user said about this person. It asks only one time."""
    if one.consent:
        return one.consent
    asked = questions.about_consent(one)
    print(f"\n{asked.text} {asked.form.model_fields['consent'].description}")
    return people.Consent(said=_who())


def _who(old: str = "") -> people.Said:
    answers: dict[str, people.Said] = {"m": "This is me", "a": "This person agreed"}
    key = next((x for x in answers if answers[x] == old), "")
    now = f"  [{old}]" * bool(old)
    said = _ask(f"  [m]e  [a] person who agreed  [q]uit{now}:", "ma", key)
    if said == "q":
        raise ValueError("without this answer, eidolon does nothing for this person")
    return answers[said]


def _start(one: people.Person) -> people.Person:
    """Ask for the details of a person, one line for each."""
    said, problem = questions.typed(one), ""
    while True:
        form = questions.about_person(said, one.label if one.id else "", problem)
        print(f"\n{form.text}\nPress Enter to keep a value, or - to remove it.")
        for name, field in form.form.model_fields.items():
            print(f"\n{field.title}. {field.description}")
            ask = _who if name == "consent" else partial(_value, name)
            said[name] = ask(said[name])
        try:
            return people.tell(questions.told(said, problem), one.id)
        except ValueError as e:
            problem = f"{e}"


def _value(name: str, old: str) -> str:
    """The value that the user types, or the old one. A wrong value comes again."""
    while True:
        try:
            value = input(f"  [{old}]: ").strip() or old
            value = "" if value == "-" else value
            Details.model_validate({name: value})
            return value
        except EOFError:
            raise ValueError("the form has no answer") from None
        except ValidationError as e:
            print(f"  {problems(e)}")


def _gh(*args: str) -> subprocess.CompletedProcess[str]:
    """Call the GitHub API with the login of the user. Raises OSError without gh."""
    return subprocess.run(["gh", "api", *args], capture_output=True, text=True)


def _github(person: str, fields: list[str]) -> bool:
    """Clear the fields with the GitHub login of the user, and keep the old values."""
    try:
        old = json.loads(_gh("/user").stdout)
        path = repository.folder(person) / f"github-{old['login'].lower()}.json"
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
    name = f"github-{login.lower()}.json"
    if not (path := next(repository.output_dir().rglob(name), None)):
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


def _do(person: str, leak: Leak) -> str:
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
            if not _github(person, list(fields)):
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


def _numbers(who: str, count: int) -> list[int] | None:
    """The answer of the user to a numbered list. None: no answer now."""
    question = f"  Which are about {who}? Numbers, [n]one, [l]ater or [q]uit: "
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
    """Ask about the leaks that can be about another person."""
    who = questions.you(people.load(state.person))
    mine: list[str] = []
    others: list[str] = []
    for leak in [x for x in _leaks(state) if x.status == "undecided"]:
        _show(leak)
        values = list(leak.fix.inputs.get("values") or [])
        if len(values) < 2:
            said = _ask(f"  Is this about {who}? [y]es  [n]o  [l]ater  [q]uit:", "ynl")
            if said == "q":
                break
            {"y": mine, "n": others}.get(said, []).extend(values)
            continue
        for number, value in enumerate(values, 1):
            print(f"  {number}. {sanitize_inline(value)}")
        numbers = _numbers(who, len(values))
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
        result = _do(state.person, leak)
        if result == "quit":
            break
        if result != "later":
            state = runner.answer(state, [leak.id], result)
    _print(state)


_TITLES = {
    "closed": "CLOSED",
    "open": "OPEN",
    "undecided": "NOT DECIDED, is this the right person?",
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
    if pages := numbers(people.requests_of(state)):
        shown = ", ".join(f"{count} {word}" for word, count in pages.items())
        print(f"\nPAGES ON PEOPLE-SEARCH SITES: {shown}")
        print(f"  Run 'eidolon optout{people.hint(state.person)}' for the next step.")
    if count := progress(state.leaks):
        print(f"\n{count}.")
    if waits := [x.check_on for x in state.leaks if x.status == "done" and x.check_on]:
        print(f"\nTo prove the changes, run 'eidolon verify' on {min(waits)} or later.")


def _answer(args: argparse.Namespace) -> None:
    """Ask what the server asks: the details of the person, or what waits for them."""
    one = people.meant(args.person)
    if args.details or not one.id:
        one = asyncio.run(dialog.start(terminal.ask, args.person))
        file = repository.folder(one.id) / "details.toml"
        return print(
            f"\nSaved: {sanitize_inline(one.label)}. You can also change {file}"
        )
    try:
        state = asyncio.run(dialog.approve(terminal.ask, one.id, args.again))
    except optouts.NothingWaits:
        return print("No question waits for you.")
    print(f"\nSaved. Your AI client can go on.\n\n{optouts.status(state)}")


def _delete(args: argparse.Namespace) -> None:
    if args.older_than is None:
        one = people.named(args.person)
        what = f"all data of {sanitize_inline(one.label)}"
        if args.yes or _ask(f"Delete {what} for good? [y]es [n]o:", "yn") == "y":
            people.delete(one.id)
            print(f"Deleted: {what}.")
        return
    if args.older_than < 1:
        raise ValueError("--older-than needs 1 day or more")
    last = datetime.now(timezone.utc) - timedelta(days=args.older_than)
    who = [people.named(args.person)] if args.person else people.everyone()
    every = [x for one in who for x in repository.scans(one.id)]
    old = [x for x in every if x.name < repository.file_name(last)]
    if not old:
        raise ValueError("there is no such scan")
    what = counted(len(old), "scan")
    if args.yes or _ask(f"Delete {what} for good? [y]es [n]o:", "yn") == "y":
        for path in old:
            # an older version wrote reports next to the scan
            for file in path.parent.glob(f"{path.stem}*"):
                file.unlink()
        print(f"Deleted: {what}.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="eidolon")
    commands = parser.add_subparsers(dest="command", required=True)
    for name, text in (
        ("start", "Give or correct the details of a person"),
        ("answer", "Answer the open questions of Eidolon"),
        ("fix", "Go through the leaks of a person, one at a time"),
        ("optout", "Leave the people-search sites, one step at a time"),
        ("verify", "Scan again, and show which leaks are closed"),
        ("report", "Print the report of the last scan"),
        ("delete", "Delete all data of a person, or the old scans"),
        ("undo", "Write the old values of your GitHub profile again"),
    ):
        command = commands.add_parser(name, help=text, description=text)
        if name != "undo":
            text = "The id or a part of the name. Default: the only person"
            if name == "start":
                text = 'The id, or a name such as "Jane Doe, Albany, NY"'
            command.add_argument("person", nargs="?", default="", help=text)
    which = commands.choices["answer"].add_mutually_exclusive_group()
    which.add_argument(
        "--details", action="store_true", help="Correct the details of the person"
    )
    which.add_argument(
        "--again", action="store_true", help="Correct the answers that you gave"
    )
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
        help="Print the sites, states and dates as CSV, without personal data",
    )
    text = "Print the Gmail filters that forward only the mail of the sites"
    filters = commands.add_parser("mail-filter", help=text, description=text)
    filters.add_argument(
        "--to", required=True, help="The mailbox for the answers of the sites"
    )
    delete = commands.choices["delete"]
    delete.add_argument(
        "--older-than",
        type=int,
        metavar="DAYS",
        help="Delete only the scans of this age. Default: of each person",
    )
    delete.add_argument("--yes", action="store_true", help="Do not ask")
    commands.choices["verify"].add_argument(
        "--due",
        action="store_true",
        help="Scan only if a change is old enough to check. Use it in a daily job",
    )
    return parser


def main(argv: list[str]) -> None:
    args = build_parser().parse_args(argv)
    try:
        _run(args)
    except (FileNotFoundError, ValueError) as e:
        sys.exit(f"Error: {e}")


def _run(args: argparse.Namespace) -> None:
    if args.command == "delete":
        return _delete(args)
    if args.command == "answer":
        return _answer(args)
    if args.command == "mail-filter":
        return print(mail_filters(args.to), end="")
    if args.command == "undo":
        return _undo()
    if args.command == "start":
        one = _start(people.meant(args.person))
        file = repository.folder(one.id) / "details.toml"
        print(f"\nSaved: {sanitize_inline(one.label)}. You can also change {file}")
        return print(f"Next: eidolon optout{people.hint(one.id)}")
    if args.command == "optout":
        ask = not (people.everyone() or args.due or args.results)
        one = _start(people.meant("")) if ask else people.named(args.person)
        state = runner.state_of(one.id)
        if args.results:
            return print(optout.results(state), end="")
        if args.due:
            return print(optouts.status(state))
        people.allow(one.id, consent(one))
        return optout.run(state, _ask)
    if args.command == "report":
        from eidolon.report import render

        return print(render(repository.load(people.named(args.person).id)))
    state = runner.plan_of(args.person)
    if args.command == "fix":
        return _fix(state, args.all)
    if args.due and not due(state):
        return print("No change is due for a check.")
    one = people.load(state.person)
    people.allow(one.id, consent(one))
    state = runner.scan_person(one.id)
    _print(state)
    for source in state.failed_sources():
        print(f"[FAILED] {source}")
    print(f"\nFor the report: eidolon report{people.hint(state.person)}")
