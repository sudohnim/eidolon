# Eidolon

## Purpose

A local privacy audit tool.
It scans a person (email, phone, name, username), gives one list of leaks, and helps to close them one at a time.
The main interface is the MCP server with its skills. The command line does the same without a model.

The model of the MCP client reads what the tools return.
A scan itself uses no model.

## Stack

- Python 3.12 and later, uv, pydantic 2, httpx
- `mcp` (FastMCP) for the server, over stdio
- pytest and hypothesis, black, isort, flake8, mypy
- Docker only for `bin/run.sh`, which adds Blackbird

No model library, no graph library and no print library. Do not add them back.

---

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

---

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

---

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

---

## Output

One JSON file for each scan in `RESULTS_OUTPUT_PATH`: `YYYY-MM-DD_<scan_id>.json`.
It has all findings and the leaks. Passwords in it are masked.
`eidolon/report/` makes the Markdown report from it on request. The report names the hosts that got data of the person.

- `subjects/`: what the user said about each person. Test mode uses `test-subjects/`.
- `undo/`: the old values of a profile.
- `lock.db`: an empty file. A program that changes an answer holds it, and the others wait.
- `local.key`: the key for the marks that replace private values.

`output/` can hold scans of other people. Do not open them.

---

## Tests

```bash
TEST_MODE=true uv run pytest -q
./bin/lint.sh          # black, isort, flake8, mypy
./bin/lint.sh --fix    # correct the format first
uv run python tests/agent_trial.py    # a model does an opt-out on an invented site
```

`TEST_MODE=true` makes each source return its fixture, so no test sends a request.
The hook `.githooks/pre-commit` runs `bin/lint.sh` before each commit. `git config core.hooksPath .githooks` turns it on.
`.github/workflows/ci.yml` runs all of it on each push, with Python 3.12 and 3.13.
`tests/test_documents.py` checks the commands and the paths in this file.

---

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

---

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

---

## Lessons

- **uvx** ignores `uv.lock` and the overrides in `pyproject.toml`. The plugin starts with `uv run --frozen`, and each build needs only `uv`.
- **Google Custom Search** is closed to new customers. **EasyOptOuts** has no API. **Exodus** shows the same trackers for each user of an app. Do not add them back.
- **HIBP** answers in PascalCase. Spam lists have only `Name`, so each other field has a default. It takes no phone number.
- **Whoxy** pages with `search_after`, has one record for each version of a domain, and gives `*****` for hidden details.
- **DeHashed** needs only `DEHASHED_API_KEY` in v2.
- **CourtListener**: `/api/rest/v4/search/?type=r` searches by name, and its fields are camelCase. `/dockets/` takes only an ID.
- **OpenCorporates** puts each record in `{"officer": {"company": {}}}`.
- **Scrapfly** and **Apify** got around the bot protection of people-search sites. Do not add them back.
- **Numverify** gives the carrier of a number, and no leak. Do not add it back.
- **Maigret** takes minutes for all sites. `MAIGRET_TOP_SITES` limits it.
- **GHunt** needs one login (`bin/ghunt-login.sh`), and `bin/patch-ghunt.py` corrects it in the image.
- **Blackbird** is not on PyPI. The image has it, with a fixed commit.
- **Fake leads**: a phone number such as 234-567-8901 and a private IP address start no follow-up search.

---

## Future Paid Integrations

These are prioritized by **novelty** - i.e., they surface a new type of data or attack surface not already covered by the free tool stack. Lower items are incremental improvements to existing coverage.

Integrate when the tool has paying clients who justify the cost.

| # | Tool | What it adds | Cost | Link |
|---|------|-------------|------|------|
| 1 | **Optery API** | Data broker removal across 635+ brokers - white-label API designed for resellers. Closes the biggest competitive gap vs. DeleteMe/Kanary. No minimums; contact support@optery.com for pricing. Handles re-population monitoring so removals don't expire silently. | Negotiated per engagement | https://www.optery.com/api/ |
| 2 | **Intelligence X (IntelX)** | Deep web, dark web, and Tor site indexing + full paste/leak archives going back years. Free tier is 2 searches/day (not viable for automated scans). Enterprise access unlocks the breach content API. | ~€7,000/year (enterprise) | https://intelx.io |
| 3 | **DeHashed** (implemented) | Raw breach record contents - actual plaintext or hashed passwords, not just "you were in this breach." Also surfaces physical addresses and phones embedded in breach dumps - fills the physical data gap when broker scan returns nothing. | ~$5/month | https://dehashed.com |
| 4 | **Twilio Lookup v2** | Real-time SIM swap detection (carrier line-type, ported status, identity match). Surfaces active SIM swap fraud - not detectable by any free tool. | $0.01–$0.04/lookup | https://www.twilio.com/docs/lookup/v2-api |
| 5 | **TrueCaller** | Crowdsourced phone identity - caller name, spam score, carrier. Extends phone pivot beyond what phonenumbers/Numverify return. Note: official API requires partnership; unofficial endpoints exist but are fragile. | Unofficial/free API (fragile) | https://www.truecaller.com/blog/features/truecaller-api |
| 6 | **SecurityTrails** | Full DNS history and WHOIS change log for any domain. Find infrastructure a target owns or has historically operated. Extends the domain sources with years of historical data. | ~$50/month (Freelancer) | https://securitytrails.com/corp/api |
| 7 | **Whoxy** (implemented) | Reverse WHOIS - given an email, find all domains they've ever registered. Surfaces business activity, company names (pivot to OpenCorporates), physical addresses from WHOIS registrant data, and expired domains (impersonation risk). | $3/month | https://www.whoxy.com |
| 8 | **RentCast** | Property ownership records by address or owner name. Links physical addresses to full ownership history, assessed value, and landlord relationships. US coverage only. | ~$35/month | https://app.rentcast.io/api |
| 9 | **ProxyCurl** | LinkedIn profile data via official LinkedIn API. Returns employment history, skills, connections count without requiring a logged-in account or scraping. Fills the gap Maigret/Blackbird leave on LinkedIn. | $0.01/profile | https://nubela.co/proxycurl |
| 10 | **OpenSanctions** | Sanctions lists, PEPs (politically exposed persons), and criminal watchlists from 100+ government sources. Relevant for high-risk clients or due diligence use cases. | Free (non-commercial) / $300/month (SaaS) | https://www.opensanctions.org |

<!-- rtk-instructions v2 -->
# RTK (Rust Token Killer) - Token-Optimized Commands

## Golden Rule

**Always prefix commands with `rtk`**. If RTK has a dedicated filter, it uses it. If not, it passes through unchanged. This means RTK is always safe to use.

**Important**: Even in command chains with `&&`, use `rtk`:
```bash
# ❌ Wrong
git add . && git commit -m "msg" && git push

# ✅ Correct
rtk git add . && rtk git commit -m "msg" && rtk git push
```

## RTK Commands by Workflow

### Build & Compile (80-90% savings)
```bash
rtk cargo build         # Cargo build output
rtk cargo check         # Cargo check output
rtk cargo clippy        # Clippy warnings grouped by file (80%)
rtk tsc                 # TypeScript errors grouped by file/code (83%)
rtk lint                # ESLint/Biome violations grouped (84%)
rtk prettier --check    # Files needing format only (70%)
rtk next build          # Next.js build with route metrics (87%)
```

### Test (60-99% savings)
```bash
rtk cargo test          # Cargo test failures only (90%)
rtk go test             # Go test failures only (90%)
rtk jest                # Jest failures only (99.5%)
rtk vitest              # Vitest failures only (99.5%)
rtk playwright test     # Playwright failures only (94%)
rtk pytest              # Python test failures only (90%)
rtk rake test           # Ruby test failures only (90%)
rtk rspec               # RSpec test failures only (60%)
rtk test <cmd>          # Generic test wrapper - failures only
```

### Git (59-80% savings)
```bash
rtk git status          # Compact status
rtk git log             # Compact log (works with all git flags)
rtk git diff            # Compact diff (80%)
rtk git show            # Compact show (80%)
rtk git add             # Ultra-compact confirmations (59%)
rtk git commit          # Ultra-compact confirmations (59%)
rtk git push            # Ultra-compact confirmations
rtk git pull            # Ultra-compact confirmations
rtk git branch          # Compact branch list
rtk git fetch           # Compact fetch
rtk git stash           # Compact stash
rtk git worktree        # Compact worktree
```

Note: Git passthrough works for ALL subcommands, even those not explicitly listed.

### GitHub (26-87% savings)
```bash
rtk gh pr view <num>    # Compact PR view (87%)
rtk gh pr checks        # Compact PR checks (79%)
rtk gh run list         # Compact workflow runs (82%)
rtk gh issue list       # Compact issue list (80%)
rtk gh api              # Compact API responses (26%)
```

### JavaScript/TypeScript Tooling (70-90% savings)
```bash
rtk pnpm list           # Compact dependency tree (70%)
rtk pnpm outdated       # Compact outdated packages (80%)
rtk pnpm install        # Compact install output (90%)
rtk npm run <script>    # Compact npm script output
rtk npx <cmd>           # Compact npx command output
rtk prisma              # Prisma without ASCII art (88%)
```

### Files & Search (60-75% savings)
```bash
rtk ls <path>           # Tree format, compact (65%)
rtk read <file>         # Code reading with filtering (60%)
rtk grep <pattern>      # Search grouped by file (75%). Format flags (-c, -l, -L, -o, -Z) run raw.
rtk find <pattern>      # Find grouped by directory (70%)
```

### Analysis & Debug (70-90% savings)
```bash
rtk err <cmd>           # Filter errors only from any command
rtk log <file>          # Deduplicated logs with counts
rtk json <file>         # JSON structure without values
rtk deps                # Dependency overview
rtk env                 # Environment variables compact
rtk summary <cmd>       # Smart summary of command output
rtk diff                # Ultra-compact diffs
```

### Infrastructure (85% savings)
```bash
rtk docker ps           # Compact container list
rtk docker images       # Compact image list
rtk docker logs <c>     # Deduplicated logs
rtk kubectl get         # Compact resource list
rtk kubectl logs        # Deduplicated pod logs
```

### Network (65-70% savings)
```bash
rtk curl <url>          # Compact HTTP responses (70%)
rtk wget <url>          # Compact download output (65%)
```

### Meta Commands
```bash
rtk gain                # View token savings statistics
rtk gain --history      # View command history with savings
rtk discover            # Analyze Claude Code sessions for missed RTK usage
rtk proxy <cmd>         # Run command without filtering (for debugging)
rtk init                # Add RTK instructions to CLAUDE.md
rtk init --global       # Add RTK to ~/.claude/CLAUDE.md
```

## Token Savings Overview

| Category | Commands | Typical Savings |
|----------|----------|-----------------|
| Tests | vitest, playwright, cargo test | 90-99% |
| Build | next, tsc, lint, prettier | 70-87% |
| Git | status, log, diff, add, commit | 59-80% |
| GitHub | gh pr, gh run, gh issue | 26-87% |
| Package Managers | pnpm, npm, npx | 70-90% |
| Files | ls, read, grep, find | 60-75% |
| Infrastructure | docker, kubectl | 85% |
| Network | curl, wget | 65-70% |

Overall average: **60-90% token reduction** on common development operations.
<!-- /rtk-instructions -->