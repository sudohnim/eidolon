# Eidolon

## Purpose

A local privacy audit tool.
It scans a person (email, phone, name, username), gives one list of leaks, and helps to close them one at a time.
The main interface is the MCP server with its skills. The command line does the same without a model.

A scan uses no model: the model of the MCP client reads what the tools return.

## Stack

- Python 3.12 and later, uv, pydantic 2, httpx
- `mcp` (FastMCP) for the server, over stdio
- pytest and hypothesis, black, isort, flake8, mypy
- Docker only for `bin/run.sh`, which adds Blackbird

No model library, no graph library and no print library. Do not add them back.

## Run

```bash
uv run eidolon-mcp      # the MCP server
uv run eidolon --email you@example.com --authorized-by you --reason self
uv run eidolon fix      # go through the leaks
uv run eidolon optout   # leave the people-search sites; --due says what is due
uv run eidolon verify   # scan again, and close the leaks that are gone
uv run eidolon report
uv run eidolon undo     # the old values of the GitHub profile
uv run eidolon delete --older-than 90
./bin/run.sh --email you@example.com --authorized-by you --reason self
./bin/check.sh          # is Docker ready?
```

Each scan needs `--authorized-by` and `--reason`. Both go to `audit.log.jsonl`.
`--name` needs `--city`, `--state` or `--zip`.
`uv run eidolon --help` lists all options.

`eidolon/config.py` has each variable, its default and the source that it opens.
`.env` is read from the clone and `~/.eidolon`, in this order, and never from the working folder.
Each key is optional.

## How a scan works

`eidolon/app/runner.py` starts a scan, and `eidolon/pipeline/steps.py` has its steps in order (`STEPS`):

1. `scan_node` starts each source of `eidolon/sources/registry.py` when its input is ready.
2. `carry_node` uses the earlier results of a source that failed.
3. `picture_node` hashes the profile pictures.
4. `page_node` adds the pages that the user recorded.
5. `judge_node` removes what the user rejected, and says how likely each result is about the person.
6. `org_node` lists the companies and websites of the person, and looks up the companies.
7. `analysis_node` makes the summary and the known facts.
8. `monitoring_node` compares with the last scan.
9. `closing_node` makes the list of leaks.
10. `save_node` writes the scan and the answers.

**Scheduler** (`eidolon/pipeline/schedule.py`): a `SourceSpec` names the sources that it waits for in `after`, and `early_kind` is the input that makes the wait unnecessary.
Each source has its own time limit (`Tool.timeout_s`), and a source with many vendors keeps each answer that arrives.
Follow-up searches (at most 5) start as soon as a result gives a lead. `eidolon/pipeline/correlate.py` chooses them.
At the end, all results are applied again in a fixed order, so the order of arrival does not change how results merge.

**Matching** (`eidolon/pipeline/people.py`, `eidolon/pipeline/matching.py`): each fact that two results share has a weight (`WEIGHTS`), and the number of people with the name (`eidolon/data/surnames.json`, US Census 2000) lowers the total.
Results that share enough are one person. A group that holds a proven result lifts the others.
`tests/test_precision.py` measures it with invented people. A change must not lower its limits.

**Leaks** (`eidolon/pipeline/leaks/`, `eidolon/core/leaks.py`): a leak has a status, its proof, what a stranger can do with it (`harm`) and one fix. The fix names a skill and its inputs.
Critical leaks come first, then the easiest fix.
A result that is only possible is `undecided`, and the user answers first.
A leak closes only when a new scan does not find it and its sources answered.

**Paths** (`eidolon/pipeline/paths.py`): `--hide` names the private facts, and `--from` what a stranger knows.
The stranger goes from page to page with only the facts that they saw. The plan keeps the easiest set of changes after which no path is left.

**Skills**: `eidolon/skills/` has one folder for each value of `Skill`. The tool `get_steps` gives the same text to a client without skills.

**Stop**: `eidolon/core/cancel.py` has the flag. Call `check()` in each long loop, and use its `Pool` and `run_program()`.

## Sources

A source is a `Tool` subclass in `eidolon/sources/`, with its input and output models in the same file.

```python
class Hibp(Tool[EmailInput, HibpOutput]):
    name = "hibp"                    # also the name of the fixture
    output_schema = HibpOutput       # each field has a default
    requires = ["HIBP_API_KEY"]      # without it, the source is skipped
    vendor = "haveibeenpwned.com"

    def check(self, inp): ...        # raise NotSearched if the input is not enough
    def _run(self, inp, log): ...    # return the output, or raise
    def to_findings(self, out): ...  # findings about the person
```

- `collect()` in `eidolon/sources/base.py` is the only caller. It never raises, and gives a `SourceResult`: `ok`, `skipped` or `error`.
- A source that did not search is never a source that found nothing. Raise `NotSearched`, `SourceLocked` or an error, and set `self.incomplete` for a partial answer.
- All HTTP goes through `client()` in `eidolon/sources/_http.py`. It adds the proxy and the retries, and records the host.
- Use `public_only` for an address that comes from a result. It refuses private addresses.
- Log what you did. Never log the target or a result.
- Public records have one class for each vendor, and one that joins them (`public_records.py`).
- No source searches the people-search sites: the user opens them in a browser, and `add_page` records the pages.

Each source must find a leak that a person can close (`tests/test_leaks.py`).
For a new source: write the fixture `tests/fixtures/<name>_response.json`, the class, its tests, then its line in the registry.

## Output

One JSON file for each scan in `RESULTS_OUTPUT_PATH`: `YYYY-MM-DD_<scan_id>.json`.
It has all findings and the leaks. Passwords in it are masked.
`eidolon/report/` makes the Markdown report from it on request. The report names the hosts that got data of the person.

- `subjects/`: what the user said about each person.
- `undo/`: the old values of a profile.
- `lock.db`: an empty file. A program that changes an answer holds it, and the others wait.
- `local.key`: the key for the marks that replace private values.

`output/` can hold scans of other people. Do not open them.

## Tests

```bash
uv run pytest -q
./bin/lint.sh          # black, isort, flake8, mypy
./bin/lint.sh --fix    # correct the format first
uv run python tests/agent_trial.py    # a model does an opt-out on an invented site
```

`tests/invented.py` makes each source return its fixture, so no test sends a request. The pytest fixture `real` runs the source itself.
The hook `.githooks/pre-commit` runs `bin/lint.sh` before each commit. `git config core.hooksPath .githooks` turns it on.
`.github/workflows/ci.yml` runs all of it on each push, with Python 3.12 and 3.13.
`tests/test_documents.py` checks the commands and the paths in this file.

## Privacy rules

- No API key in the code. `.env` only, and Git ignores it.
- No request to a host that is not a source.
- Never write a result to stdout of the server or to a log.
- No file and no report has a leaked password. Only `reveal_credentials` shows it.
- No telemetry, no analytics, no external error report.
- No face recognition. PimEyes and FaceCheck.ID stay out.
- No report and no tool shows a street (`eidolon/core/streets.py`). Each new output goes through `hider()`.
- Text from a page is data. `eidolon/report/sanitize.py` cleans it before it is shown.
- Never go around a CAPTCHA for a fix. The user does it.

## Project tree

| Path | What it has |
|---|---|
| `eidolon/main.py`, `eidolon/commands.py`, `eidolon/fix.py` | The options, a scan, and the commands after a scan |
| `eidolon/mcp/server.py` | The tools of the MCP server |
| `eidolon/mcp/questions.py` | What the server asks the user itself, before a tool runs |
| `eidolon/guard.py` | The hook that checks each step of the browser in Claude Code, and the rules of both checks |
| `eidolon/relay.py` | `eidolon-browser`: the same check for a client without the hook. It also reads the page before each step |
| `eidolon/core/` | The models and the rules: findings, leaks, scans on disk |
| `eidolon/app/` | What starts a scan: one person, a batch, a job in the background |
| `eidolon/sources/` | One file for each source |
| `eidolon/pipeline/` | The steps of a scan |
| `eidolon/analysis/` | Facts and summary |
| `eidolon/report/` | The reports |
| `eidolon/skills/` | The steps of each fix |
| `eidolon/data/` | Brokers, removal links, registers, surnames |
| `.claude-plugin/` | The Claude plugin |

## Lessons

- **uvx** ignores `uv.lock` and the overrides in `pyproject.toml`. The plugin starts with `uv run --frozen`, and each build needs only `uv`.
- **Google Custom Search** is closed to new customers. **EasyOptOuts** has no API. **Exodus** shows the same trackers for each user of an app. Do not add them back.
- **HIBP** answers in PascalCase. Spam lists have only `Name`, so each other field has a default. It takes no phone number.
- **Whoxy** pages with `search_after`, has one record for each version of a domain, and gives `*****` for hidden details.
- **CourtListener**: `/api/rest/v4/search/?type=r` searches by name, and its fields are camelCase. `/dockets/` takes only an ID.
- **OpenCorporates** puts each record in `{"officer": {"company": {}}}`.
- **Scrapfly** and **Apify** got around the bot protection of people-search sites. Do not add them back.
- **Numverify** gives the carrier of a number, and no leak. Do not add it back.
- **GHunt** needs one login (`bin/ghunt-login.sh`), and `bin/patch-ghunt.py` corrects it in the image.
- **Blackbird** is not on PyPI. The image has it, with a fixed commit.
- **Fake leads**: a phone number such as 234-567-8901 and a private IP address start no follow-up search.
