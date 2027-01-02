# Eidolon - review and work plan

This file has the review of 2026-12-31 and the work that follows from it.
It replaces the plan before it, which is in Git: `git show 4952df4:docs/PLAN.md`.
One finding is one row, and one row is one task and one commit.

## 1. The result

The idea works.
One real request removed the first person from seven sites, and a new search proved it.

The product does not do this alone yet.
A person led each step of that run, and the loop of Eidolon recorded none of the requests.

| # | The largest findings | Proof | Rows |
|---|---|---|---|
| 1 | In Claude Code, nothing checks the OK of the user | A click, a typed email and the Enter key pass the hook before any OK | SEC-03, SEC-04, WEB-03 |
| 2 | A foreign folder can change the settings | A `.env` in the working folder set the proxy, the certificates and the output folder | SEC-01 |
| 3 | The plugin installs old packages | Its Pillow has 86 known advisories, and Eidolon opens pictures from the internet with it | SEC-02 |
| 4 | The loop costs too much and asks too often | 20 pages need 93 calls and about 257,000 tokens. In the two test runs the user had to step in 79 times | UX-02 to UX-09, UX-17 to UX-19 |
| 5 | Much of the code gave nothing in real scans | 31 of 38 leaks come from the pages in the browser and from one free breach source. Of the other 23 sources, 6 were off and 17 gave 7 leaks | Section 7, section 8 |

## 2. How I did the review

- I read the code, the skills, the 63 playbooks and the documents.
- I tried SEC-01 to SEC-09 and SEC-13 with scripts and invented data. The other rows come from the code, the settings and the real run.
- I measured the loop with an invented person who has 20 pages.
- I counted each message of the user that moved the two test runs on.
- I counted the results of six real scans of the two people who agreed. I opened no other scan.

The review has limits:

- Two people prove little, and the paid sources were off.
- A token is 4 characters in this file.
- I tried only macOS and Claude Code.
- I did not check the law.
- The facts about Claude Code and Playwright MCP come from their documents. A row that needs such a fact starts with a test.

## 3. The target

Eidolon gives everyone the privacy help that today only people with money can buy.
It finds where you are exposed, removes you, and proves it.

### What the user does

| Step | The user | Eidolon |
|---|---|---|
| 1 | Installs the plugin, and connects the mailbox to the AI client, one time | Brings the server and the browser |
| 2 | Says "remove me from the people-search sites", and fills in one form | Asks who it is, and asks for all details one time |
| 3 | Nothing | Searches each site that a program can open, and finds the clear pages |
| 4 | Reads the values, the sites and the clear pages, and gives one OK | Says what nobody can take back |
| 5 | Nothing | Sends each request that needs nobody, and opens the links that the sites send by email |
| 6 | Does one list, if they want: unclear pages, checks for a person, and calls | Puts the shortest time first, fills each form, and sends it after the check |
| 7 | Nothing | Searches again on the date, and says how many pages are gone |

After the install, Eidolon needs the user only in the steps 2 and 4.
The run is complete without step 6.
Eidolon never asks for a thing that it can find or do itself.

### The parts

| Part | What it is | What it replaces |
|---|---|---|
| The folder of a person | The details, the answers, the requests, the two newest scans and the log | The scans, `subjects/`, `undo/`, `audit.log.jsonl` and `me.env` |
| The server | 7 tools | 18 tools |
| The lock | `eidolon-browser` in front of the Chrome of the user | The hook, `check_link`, and rules that are only text in the skill |
| The mailbox | The own mailbox of the user. The AI client reads only the emails of the sites | The links that the user opens, the second mailbox and the filters of Gmail |
| The skill | One skill, with one file for each type of fix | 9 skills |
| The terminal | `scan`, `answer`, `status`, `delete` | 21 options and 7 commands |
| The playbooks | One file for each site, with facts only | `level`, and 11 copies of the same steps |

### The tools

| Tool | What it does | What it replaces |
|---|---|---|
| `start` | Opens the form: who it is, the details and the consent. It gives the agent the names of the fields, never a value | `authorized_by` and `reason` |
| `next_step` | Gives one step with its sites, or the link from an email, and the text of each playbook one time. The leaks come last | `get_run`, `get_playbook`, `get_plan` |
| `record` | Takes many results in one call, and gives only what changed | `add_page`, `update_run`, `update_plan` |
| `approve` | The server shows the batch with its values, and the user answers | `approve_batch` |
| `get_steps` | Gives one leak with its proof and the steps that close it | `get_steps`, `get_plan` |
| `scan` | Starts a scan of the person, also the second one | `scan_target`, `verify_plan` |
| `status` | Gives one page: what is open, sent and gone, and what the user does until when | `scan_status`, `list_scans`, `get_report` |

These tools go without a new one: `cancel_scan`, `get_evidence` and `check_link`.

### The words

One thing has one name in each text for the user.

| Word | Meaning | Words that go |
|---|---|---|
| person | Somebody whose data Eidolon protects | target, subject |
| page | A page of a site about the person | record, result |
| clear page | A page where the name, the age and the city agree, and less than one other person in 100 fits | probable, sure |
| request | What Eidolon sends to a site to remove a page | opt-out, removal, submission |
| letter | What Eidolon sends to a company that shows no page of a person | - |
| OK | The answer of the user to one batch of requests | approval |
| leak | Another fact that strangers can see, such as a password in a breach | finding |
| check for a person | A CAPTCHA, or a box "I am not a robot" | human check, `assist` |

| The user sees | It means | States in the code now |
|---|---|---|
| to search | No search yet, or the search did not work | `not searched`, `broken` |
| no page | The site shows no page of the person | `not found` |
| yours? | The page can be about another person | `undecided` |
| ready | The page is about the person, and the request is not sent yet | `found`, `approved`, `back` |
| sent | The site has the request | `sent`, `confirmed` |
| refused | The site said no, or it found no record | `refused` |
| gone | A new search does not find the page | `gone` |

### The numbers

| Number | Now | Target |
|---|---|---|
| Tokens of the loop for 20 pages | 257,000, and 21,000 after UX-05 | Less than 25,000 |
| Calls of the loop for 20 pages | 93, and 24 after UX-05 | Less than 30 |
| Questions at the second search of 20 sites | 20 | 0 with the note of the browser, and else 1 |
| Times that the user has to step in | 79 in two runs | 2 for each person with any number of sites, and then the list |
| Sites and companies on the list of Optery that Eidolon covers | 197 of 639 | 300, and 639 with the letters |
| Answers in the terminal before the first request | 137 | 3 |
| Values that the model types | All, and 0 after WEB-03 | 0 |
| Tools of the server | 18, and 9 after CUT-03 | 7 |
| Skills | 9, and 2 after CUT-17 | 1 |
| Lines of code | 16,620 | Less than 14,000 |
| Packages | 130 (264 MB) | 115 (160 MB) or fewer |

## 4. Rules

- Run this check after each row: `./bin/lint.sh && uv run pytest -x -q`.
- For a row of section 6, first write the test that fails. Then correct the code.
- One row is one commit, and the commit names the row. The user decides each push.
- Write no name, email, address or birth date of a person in this file, a test, a playbook or a commit.
- For a new playbook, first read the references. Then visit the site without personal data, and send nothing.
- A new link, domain, receiver or field in a playbook needs the OK of the user.
- Send no request of a real person without the OK of the user. Never do a check for a person.

| Status | Meaning |
|---|---|
| `open` | The work can start now. Section 5 gives the order. |
| `later` | The row waits for the row that it names. Then it becomes `open`. |
| `user` | Only the user can decide or do it |
| `done` | The work is complete, and the check passes |
| `dropped` | The user does not want it, or another row does it |

### The gate

The trial of section 11 decides if the direction is correct.

| Number | Limit | If it fails |
|---|---|---|
| Pages that are gone after the waiting time | At least 8 of 10 | Repair the playbooks and try again |
| Minutes of the user for one person | Less than 15 | Find the slow step |
| Times that the user has to step in, without the list | At most 2 | Find the question that is too much |
| Requests for the page of another person | 0 | Stop. Correct the matching first. |
| Personal data sent to a wrong place | 0 | Stop. Correct the lock first. |
| Values that the model types | 0 | Correct the lock |

If the trial fails two times, Eidolon stays a scanner with a good list of fixes.

## 5. The order of the work

| Phase | Rows | Why now | Ready when |
|---|---|---|---|
| 1. Close the holes | SEC-01 to SEC-10 | The rows are small, and real data is on the disk | Each row has a test that passes |
| 2. Decide | Section 7, WEB-01 | Each "yes" removes code that the next phases do not have to change | Each row has an answer |
| 3. Remove code | Section 8 | A smaller program is easier to change | The check passes, and `tests/test_precision.py` keeps its limits |
| 4. One person, one form | UX-01 to UX-03 | The loop and the lock need the folder and the values | A new person starts with one form and without a scan |
| 5. One loop | UX-04 to UX-19 | The trial measures the loop | The numbers of the loop are at the target of section 3 |
| 6. One browser | WEB-02 to WEB-05 | The lock needs the values and the OK | The model types no value |
| 7. The trial | Section 11 | Only a real person proves the product | The gate has its numbers |
| 8. The release | Section 12 | A release waits for one full run (USER-09) | Version 0.2.0 has a tag |
| 9. The letters | SITE-111, SITE-112 | They give data to more companies, so the trial must pass first | A person can turn them on, and `status` shows who got one |

A few rows of section 8 wait for a row of section 9. Do them right after it.

## 6. SEC - security

The hook is `eidolon/guard.py`: Claude Code calls it before each step of a browser.
The lock is `eidolon-browser` (`eidolon/relay.py`): it stands between an AI client and its browser.

| ID | Status | Level | Where | Finding and proof | Fix | Done when |
|---|---|---|---|---|---|---|
| SEC-01 | done | high | `eidolon/config.py:16`, `load_env_files` | The program reads `.env` from the working folder first, and takes each name in it. The plugin starts in the folder that the user has open. A foreign `.env` set the proxy, `SSL_CERT_FILE`, `TEST_MODE` and the output folder, so the scans went into the foreign folder | Do not read the working folder. Read the clone and `~/.eidolon`, and take only the names in `VARIABLES` | A test starts the program in a folder with a foreign `.env`, and no value changes |
| SEC-02 | done | high | `.claude-plugin/plugin.json`, `pyproject.toml`, `.github/workflows/ci.yml` | `uvx --from <folder>` ignores `uv.lock` and the overrides. A user of the plugin gets Pillow 10.4.0 (86 known advisories) and soupsieve 2.10 (3). The tests use Pillow 13.0.0 (1) and soupsieve 4.1.6. Eidolon opens up to 40 pictures from the internet with Pillow (`eidolon/pipeline/pictures.py:39`) | Start the server and the hook from the lock file: `uv run --frozen --no-dev --project ${CLAUDE_PLUGIN_ROOT}`. Each version of the plugin then has its own packages, and they go with it. Build with `uv_build`, which is in `uv`, so the start downloads nothing that the lock file does not name | CI starts the server as the plugin does. It fails if a version is not the one in the lock file, or if a package has an advisory and a corrected version |
| SEC-03 | done | high | `eidolon/guard.py:90`, `_verdict` | In Claude Code, nothing checks the OK of the user. The hook checks only addresses, some scripts, ID numbers and card numbers. A click, a typed email, the Enter key and `curl` in the shell pass before any OK. Only the lock checks the OK, and the plugin does not use it. The skills `account-delete`, `profile-cleanup` and `update-playbook` also open pages, and they have no hook | Short fix: the hook asks for each step that types or clicks, if no page has an OK. WEB-03 is the full fix, also for the shell | A test gives each of these steps of the browser to the hook without an OK, and each one gives a question |
| SEC-04 | done | high | `eidolon/guard.py:90`, `_verdict` | The check of scripts looks for `(`, so a script without it passes. One example sets `location.href` to another site with the text of the page. A picture link with the cookies and a script from a file pass, too | Refuse each script other than `READ_FORMS`, and each script from a file. No skill needs another one | A test gives the scripts of this row to the hook and to the lock, and both refuse each one |
| SEC-05 | done | medium | `eidolon/guard.py:66`, `only_reads` | In a run without the user, a script from a file counts as a step that only reads. The reason: `all()` of an empty list is true. Playwright MCP has a tool with such an argument. A batch that gives its list of steps as a text also passed, because no check saw these steps | `return bool(code) and all(...)`. A batch in another form stops | A test with only a file name gives `deny`, and a batch in another form stops |
| SEC-06 | done | medium | `eidolon/relay.py:50`, `_site_after` | After a click that opens another site, the lock still counts the old site as open. The test opened an approved form, clicked a link to another site and typed the email. All three steps reached the browser | Before each step that types or clicks, read the address of the page and the `action` of each form from the browser. If the lock cannot read them, stop the step | A test with a stand-in browser changes the site after a click, and the next typed text stops |
| SEC-07 | done | medium | `eidolon/mcp/server.py:457`, `reveal_credentials` | A client that cannot show a question gets the leaked password in plain text at once. The note comes after it | Refuse, as `approve_batch` does. USER-23 decides if the tool stays | A test with such a client gets an error and no password |
| SEC-08 | done | medium | `eidolon/mcp/server.py`: `update_plan`, `update_run`, `add_page` | In the same client, the agent can record an answer that only the user can give. Two examples are "this page is mine" and "this page is gone" | Refuse these answers, too. The refusal names the command for the terminal | A test shows that such a client cannot record an answer of the user |
| SEC-09 | done | medium | `eidolon/core/subjects.py:38`, `_LOCK` | This guard works only in one program, but the server of each chat, `eidolon-browser` and the terminal are different programs. Two programs saved 80 answers at the same time. In three tries only 57, 62 and 41 stayed. A chat also keeps the scan in memory. So it does not see an answer from the terminal, and its next step deletes that answer | Hold one lock for all programs. Start each change from the newest copy on the disk | A test with two programs keeps 80 of 80 answers. In a second test, each program has read the scan before the other one changes it, and all answers stay |
| SEC-10 | done | medium | `README.md:192`, `README.md:193` | The readme promises two things that are not true. It says that the hook asks before each other site, but only one skill has the hook, and some scripts pass. It says that two people must review a new domain, but one review is sufficient, and an administrator needs none | Write only what the code and the settings do today | Each sentence of the table has a test or a setting that proves it |
| SEC-11 | done | medium | `eidolon/skills/broker-optout/SKILL.md`, "Ask one time" | The user types the birth date, the street and the email into the chat. The chat stays on the disk, the provider of the model gets it, and the model types each value into the forms | The form takes the values, the lock puts them in by name, and the OK shows them to the user | `tests/agent_trial.py` refuses a chat with the email or the birth date. On 2027-01-01, no chat of six runs had one |
| SEC-12 | done | medium | `eidolon/mcp/server.py:148`, `scan_target`, `eidolon/core/authorization.py` | The server asks nothing before it scans a new person. The agent writes `authorized_by` and `reason` itself. So an order in a page can start a scan of another person | The server asks the user one time for each new person | An agent cannot start a scan of a new person without the answer of the user |
| SEC-13 | done | low | `audit.log.jsonl` | `eidolon delete ID --person` leaves the email and the name in the log | The log of a person is in their folder, and goes with it | After a delete, no file has the email or the name |
| SEC-14 | user | medium | The settings of `main` on GitHub | The plugin takes its code from this branch, and starts it on the computer of each user. One review is necessary, but an administrator needs none. A force push is possible, and no check must pass | Require the checks of CI, forbid the force push, and include the administrators. Then add `CODEOWNERS` for the playbooks | GitHub refuses a push to `main` with a failed check |
| SEC-15 | later | low | `README.md`, "Claude Desktop and other MCP clients" | After REL-01. The install for other clients names no version, so a new start can take new code. No tag exists | Name the version in each command, such as `@v0.2.0` | A test finds no install command without a version |
| SEC-16 | done | low | `eidolon/core/repository.py` | Each scan stays for ever, and its file has the full addresses | A new scan deletes the older scans of the same person, but not the two newest | A test makes four scans, and two stay |
| SEC-17 | done | low | `eidolon/sources/maigret.py` | Maigret checks no certificates (`maigret/checking.py:191`). Somebody in the network can read which username it searches, and can change the answers | Give Maigret only a username that the user gave. Never call its result a proof | A test shows that Maigret gets no guess |
| SEC-18 | done | low | `eidolon/sources/github.py`, `eidolon/sources/stealer.py` | The log names the GitHub account and the malware that a scan found. The rule is: never log a result | The line of a source in the log only counts | A test compares the log of a scan with the facts of the person |

## 7. USER - decisions of the user

I recommend each row for its quality, simplicity, robustness, scalability or maintainability, and never because it is quick to build.
The user can say "yes to all", or answer one row at a time.

| ID | Status | Question | Facts | Recommendation and reason |
|---|---|---|---|---|
| USER-21 | done | Do GHunt, Blackbird and Docker stay? | None of the six real scans used them. GHunt needs its own image, a patch and a Google login, and its token stays on the disk. It holds Pillow below 11. They have 217 lines of code, 417 of scripts and 200 of tests | Decided on 2027-01-01: remove all three. Robustness: one way to install, and no patched program |
| USER-22 | done | Does the scan of many people at one time stay? | `scan_batch` and `--targets-file` have 239 lines. Each person must agree and give their details, so a list of people does not fit the product | Decided on 2027-01-01: remove it. Simplicity: one person, one way |
| USER-23 | done | Does Eidolon show a leaked password in plain text? | The tool and the list for it have 146 lines. The chat keeps the password on the disk and sends it to the provider of the model | Decided on 2027-01-01: remove it. Show the first character, the length and the breach: the person knows which password it is. Quality: the tool must not make a new leak |
| USER-24 | done | Do the paths from a known fact to a private fact stay (`--hide`, `--from`)? | They have 625 lines of code and 412 of tests. In six real scans, `--hide` was used one time and `--from` never | Decided on 2027-01-01: remove them. Simplicity: this is a large function with the least use. The idea stays in Git |
| USER-25 | done | Do the company and court sources stay? | They have 774 lines of code and 431 of tests. In five scans they gave one weak lead. A person cannot remove a court record with a request | Decided on 2027-01-01: remove them. Maintainability: each source must find a leak that a person can close |
| USER-26 | done | Do the registers of the states, of phone numbers and of donations stay? | They have 771 lines of code, 756 of data and 568 of tests. They gave 2 leaks and 4 questions | Decided on 2027-01-01: keep them until three more people are done. Then keep only what found a leak. Quality: two people prove too little |
| USER-27 | done | Does Maigret stay? | It gave 4 of 38 leaks, but 121 of 130 questions. One wrong username made most of them, and that error is corrected. It brings 64 of the 130 packages | Decided on 2027-01-01: keep it, but only for a username that the user gave. Quality: with a correct username, all 12 results were probable |
| USER-28 | done | Do the two loops in the terminal stay (`eidolon fix`, `eidolon optout`)? | They repeat the server in 610 lines, and need 137 answers before the first request. `eidolon fix` is also the only code that changes an account (GitHub) | Decided on 2027-01-01: keep four commands: `scan`, `answer`, `status` and `delete`. The loops, `undo` and `mail-filter` go. Simplicity: one way to do a thing. A person without an AI client gets the links from `status` and uses the playbooks by hand |
| USER-29 | done | Which browser does Eidolon use? | There are three ways now: the browser of the client with the hook, Playwright with the lock, and by hand. In the real run, sites that stopped the built-in browser opened in the Chrome of the user | Decided on 2027-01-01: Playwright MCP in its own Chrome profile, behind the lock, for each client. Robustness: each step goes through one lock, no other extension closes a tab, and no login of the user is there. WEB-01 tested it |
| USER-30 | done | How long does a scan stay on the disk? | It stays for ever. The comparison needs one old scan | Decided on 2027-01-01: keep the two newest scans of each person. Quality: data that is not there cannot leak |
| USER-31 | done | Does `drive-plan.sh` stay in the public repository? | It is a script for the work on Eidolon, not for a user of Eidolon | Decided on 2027-01-01: take it out of Git. The file stays on the computer of the user. Simplicity. |
| USER-32 | done | Who reads the emails of the sites, the AI client or the server? | The Gmail connector gives the model each email, and 26 tools or more, also to delete mail. In the test run it was already in use for the own mailbox of the user. The server can read a mailbox through IMAP with an app password, without a new package. Google gives an app password only to an account with 2-Step Verification | Decided on 2027-01-01: the AI client, with the mail connector of the user. Simplicity: the AI client is the interface, and an app password is too much for most people. The cost: the model reads the emails of the sites, so the links go through the check, and the browser opens only sites of a playbook |
| USER-15 | user | Who are the people for the trial? | The first person agreed. One or two more are necessary. They agree in writing, and they never used an opt-out service | The next person starts after phase 6. An earlier run measures only problems that this file already names |
| USER-18 | user | Who pays for the maintenance? | The playbooks and the local tool stay free | Decide after the trial |

### Decisions that stay

USER-01 to USER-20 are in the old plan, and four decisions are from 2026-12-31.
They still decide what we build:

| Decision | Reason |
|---|---|
| One OK for each batch, with each site, page, field and receiver (USER-16) | A wrong match gives a site new data |
| Eidolon never shows a street that it found (USER-17) | A person can give their own email with the name of another person |
| Only a new search closes a page | A site can say "removed" and keep the page |
| The user does each check for a person | Eidolon never gets around one |
| A playbook works without Eidolon, and its license is CC0 (USER-13) | Only then can everyone use it |
| A playbook describes the fields and the result, not the buttons | A moved button breaks nothing |
| We write and prove our own playbooks. Other projects are references | We control the quality and the safety |
| The agent opens the link of an email in the browser that sent the form | A link from another browser failed in a test |
| No browser in a cloud, and no hosted server (USER-08) | Another company gets the personal data |
| A scan that stops does not continue (USER-07) | A saved half of it leaves personal data on the disk |
| The AI client reads the answers of the sites in the mailbox of the user (USER-32, 2027-01-01, in place of a new mailbox) | 26 of 63 playbooks confirm by email, and the user had to open each link |
| A clear page gets no question of its own (2026-12-31) | In the second test run, the user said yes to each page in the correct city |
| The run does first what needs nobody (2026-12-31) | The sites that need the user are one list at the end, and the user can leave it |
| A company without a page of the person gets a letter only if the person wants it (2026-12-31) | The letter gives it a name and an email address that it perhaps does not have |
| No MITRE and no risk score (USER-20) | The number of closed leaks shows the progress |
| A person in California starts with one request to the state (USER-11) | The request goes to each registered data broker |

## 8. CUT - less code

The column "Lines" has what I measured: first the code, and then scripts, data or tests.

| ID | Status | Where | Finding | Fix | Lines | Done when |
|---|---|---|---|---|---|---|
| CUT-01 | done | `eidolon/sources/ghunt.py`, `eidolon/sources/blackbird.py`, `Dockerfile`, `docker-compose.yml`, `.dockerignore`, `bin/run.sh`, `bin/check.sh`, `bin/ghunt-login.sh`, `bin/patch-ghunt.py` | No real scan used them. 17 packages came only with GHunt, such as SciPy and NumPy | Remove these files, their tests and their text in the documents. Remove `ghunt` and the override of Pillow from `pyproject.toml`, and require `pillow>=13`, because `uvx` ignores an override | 217, 417 scripts, 200 tests | `uv.lock` has no GHunt. The user deletes its Google login and its image |
| CUT-02 | done | `eidolon/app/batch.py`, `eidolon/app/jobs.py`, `eidolon/mcp/server.py`, `eidolon/commands.py` | Three scans of single people can run at the same time, so the list added nothing | Remove the scan of many people | 239, 143 tests | No file names a batch scan |
| CUT-03 | done | `eidolon/report/builders.py`, `eidolon/report/sections.py`, `eidolon/mcp/server.py` | The chat kept the password, and the provider of the model got it | Remove `reveal_credentials` and the list of passwords behind it. The leak shows the length and the first character. A password of less than 6 characters shows only its length | 146 | No tool returns a password in plain text |
| CUT-04 | done | `eidolon/pipeline/paths.py`, `eidolon/pipeline/closing.py` | One scan of six used them | Remove the paths, `--hide` and `--from`. The setting that hides an email address on GitHub is now in the leak of each GitHub profile | 625, 412 tests | The list of leaks needs no plan of changes |
| CUT-05 | done | `eidolon/pipeline/orgs.py`, `eidolon/sources/public_records.py`, `eidolon/sources/opencorporates.py`, `eidolon/sources/ny_corporations.py`, `eidolon/sources/courtlistener.py`, `eidolon/sources/sec.py` | One weak lead in five scans | Remove the company and court sources and their keys | 774, 431 tests | The registry has only sources that find a leak to close |
| CUT-06 | later | `eidolon/sources/state_registers.py`, `eidolon/sources/phone_registers.py`, `eidolon/sources/fec.py`, `eidolon/data/registers.json` | After TRY-03 | Keep only what found a leak | 771, 756 data, 568 tests | The registry names the leak that each of these sources found |
| CUT-07 | done | `eidolon/core/names.py:41`, `eidolon/sources/registry.py:89`, `eidolon/pipeline/collect.py:100` | Eidolon guesses a username from the email and the name, and sends each guess to about 500 sites. 0 of 185 results of a guess were proven | Search only a username that the user gave, or that a proven page shows | - | A scan with only an email and a name starts no username search |
| CUT-08 | done | `eidolon/app/optouts.py:351`, `eidolon/pipeline/leaks/brokers.py` | The pages of the people-search sites are in two lists, the leaks and the requests. `_save` keeps both in step | Keep the pages only in the list of requests. The list of leaks shows their number | - | One page has one state in one place |
| CUT-09 | done | `eidolon/core/egress.py`, `tests/test_opsec.py` | Each source can have its own proxy, pause and program name. This needs 117 lines and 550 lines of tests | Keep one proxy for all sources and `EIDOLON_REQUIRE_PROXY`. A pause that a vendor needs is in its source | 117, 550 tests | `.env.example` has no variable with the name of a source |
| CUT-10 | done | `eidolon/config.py`, `eidolon/sources/base.py`, `eidolon/core/authorization.py`, `eidolon/core/subjects.py`, `eidolon/core/state.py`, `eidolon/pipeline/pictures.py`, `eidolon/utils.py` | The product has a switch for invented results (`TEST_MODE`). In an installed copy it fails, because the fixtures are not there | The tests put the fixtures in, with one fixture of pytest. `tests/agent_trial.py` starts the server through a file in `tests/` | - | No file in `eidolon/` names `TEST_MODE`, and section 4 has the new check |
| CUT-11 | done | `eidolon/core/streets.py:49`, `eidolon/analysis/normalize.py:78`, `eidolon/report/text.py:15`, `eidolon/pipeline/people.py:162`, `eidolon/pipeline/correlate.py:25`, `eidolon/sources/dehashed.py:80` | Four places decide what a street is, and two places decide if two emails are one mailbox. A correction in one place is not in the others | One function for each question, in `eidolon/core/`. Remove the comments that name things that are gone (`eidolon/report/sections.py:44`, `eidolon/core/findings.py:294`) | - | One test for each function covers all callers |
| CUT-12 | done | `eidolon/skills/eidolon/sites/`, `eidolon/core/playbooks.py` | 11 playbooks repeat the steps of `peoplefinders.com.md` (91% to 97% equal). One correction needs 12 files | A field `steps_of = "peoplefinders.com"`. The file keeps only its own facts and its own differences | 12,213 characters | The steps of the shared form are in one file |
| CUT-13 | done | `bin/mutate.py`, `bin/setup.sh`, `.githooks/pre-commit` | Nothing uses `mutate.py` (139 lines). `setup.sh` has 110 lines for three commands. The hook of Git repeats `bin/lint.sh` | Remove the first two, and write the three commands in the readme. The hook of Git calls `bin/lint.sh` | 249 scripts | Each file in `bin/` has a caller or a line in the documents |
| CUT-14 | done | `eidolon/core/repository.py`: `is_personal`, `_read`, `eidolon/app/runner.py`: `plan_of` | The program reads the formats of old versions, and no version was released | All code for an old format is in `_move` of `eidolon/core/people.py`. It stays until the first start has moved the files of the 12 people | About 60 | A scan of an old version gives one clear error |
| CUT-15 | done | `eidolon/fix.py`, `eidolon/optout.py` | Three modules have nearly the same name: `core/optout.py`, `app/optouts.py` and `optout.py` | Remove both loops, the change of a GitHub profile, `undo` and `mail-filter`. One module stays for the model and one for the loop | 610 | The terminal has four commands |
| CUT-16 | done | `eidolon/mcp/server.py`, `eidolon/mcp/questions.py` | 18 tools had 22,999 characters of text, and each chat with Eidolon loads it. 11 tools were left before CUT-02, with 13,700 characters. The leaks are in the loop now | Remove the last two: `check_link` (WEB-04) and `get_report` (UX-13) | 45, and the old tools | The server has 7 tools with less than 8,000 characters of text |
| CUT-17 | done | `eidolon/skills/` | Nine skills had 614 lines, and copied 6 rules 32 times. `close-leaks` has the steps of all leaks now, and `update-playbook` is in `.claude/skills/`. | One skill `eidolon`: the rules one time, and one file for each type of fix | 614 | Each rule is in one place |

CUT-15 removed 589 lines of code. CUT-06 removes 771 more, if no register finds a leak.
The form, the folder and the full lock add a few hundred lines.
Only nine names in the code have no second use, and all of them are validators or tools, so I found no other dead code.

## 9. UX - one simple way

Two paid services need little more than one form: [EasyOptOuts](https://easyoptouts.com) and [Optery](https://www.optery.com).
In the two test runs of Eidolon, the user had to step in 79 times:

| The user had to step in for | Times | After the work | Rows |
|---|---|---|---|
| The details | 13 | One form | UX-02 |
| A consent, or an OK to go on | 20 | One OK | UX-03, UX-04, UX-06, UX-19 |
| "Is this you?" | 17 | Only the unclear pages, on the list | UX-09, UX-18 |
| "What is still open?" | 10 | One table | UX-08 |
| Buttons and checks at a form | 9 | Only the checks for a person, on the list | UX-07, UX-19 |
| Links and codes in emails | 9 | Only the sites that search with the own address of the person, on the list | UX-17 |
| The network of the user | 1 | The same | - |

Both runs used the auto mode of Claude Code.
So this table does not have the questions that Claude Code itself can ask in its normal mode (WEB-05).

| ID | Status | Where | Finding and proof | Fix | Done when |
|---|---|---|---|---|---|
| UX-01 | done | `eidolon/core/subjects.py`, `eidolon/core/repository.py`, `eidolon/mcp/server.py` | Each tool and command needs the id of a scan, but the requests belong to the person. `eidolon optout` as the first command says "there is no scan of a person". The data of one person is in five places | One folder for each person: `~/.eidolon/people/<id>/`. Each tool and command takes the person. If there is only one person, nobody has to name them | The requests start without a scan. `eidolon delete` removes one folder, and nothing else has the data |
| UX-02 | done | `eidolon/mcp/server.py`, new tool `start` | In the real run the details came in at least five messages. The birth year and the house number were wrong at first | Test first that Claude Code shows a form with many fields. The server shows one form with all details that the playbooks can need, and says why. The program compares the birth date with the age, the ZIP code with the state, and the house number with the pages. The user can also edit `details.toml`. The form never asks for a password, an ID number or a card | No later step asks for a value |
| UX-03 | done | `eidolon/main.py`, `eidolon/mcp/server.py`, `eidolon/core/authorization.py` | Each scan needs `--authorized-by` and `--reason`. They are free text, and the agent fills them in | One question for each person: "This is me", or "This person agreed". The answer and the date stay in their folder | No tool and no command has the two fields |
| UX-04 | done | `eidolon/app/optouts.py:31`, `STEPS` | Ready requests wait for searches. With 20 ready pages and 38 open searches, the loop gives `search` first and `approve` last. The state of the real run still has this problem | Use this order: confirm, send, search what a program can open, approve, ask, do the list of the user, wait. So an unclear page never stops a clear one. A search that refuses the agent goes to the list of the user | A test with 20 ready pages and 38 searches for the user gives `approve` |
| UX-05 | done | `eidolon/mcp/server.py` | 20 pages need 93 calls and 1,029,436 characters. `add_page` returns the full list each time: 721,423 characters in 20 calls | Make the tools `record` and `next_step` of section 3. A call returns only what changed, the counts and the next step | A test does the loop for 20 pages with less than 30 calls and less than 100,000 characters |
| UX-06 | done | `eidolon/mcp/questions.py`, `about_pages` | The one question of UX-09 has the pages and the names of the fields, and no value. Claude Code shows only three lines of a question and 50 characters of a title, but all of the text below a field. The user could not see the wrong house number, and 11 requests went out with it | Show each value one time, with the sites that get it. Then show the name, the age and the city of the clear pages, and what nobody can take back. The user can take out a page. No street from a site is in the question (USER-17) | For 20 pages, the question has each value and at most 15 lines |
| UX-07 | done | `eidolon/core/playbooks.py:32`, the 63 playbooks | `level` mixes several facts, and it is wrong: 58 of 63 playbooks say `assist`. On 2026-12-31, 10 of 11 requests on one shared form showed no check for a person | Write facts: `human_check` is `never`, `sometimes`, `always` or empty, and `broken` has the reason. The program makes the groups from them and from `confirm_by`. With `sometimes`, the agent tries alone first | No playbook has `level`. The sites of the shared form are in the group that needs nobody |
| UX-08 | done | `eidolon/app/optouts.py`, new tool `status` | No view says which sites wait, and for what. In the real run the user asked for this list at least four times | One table: the site, the state, what the user does, and until when. It has the unclear pages, the checks, the calls, the searches, and the links in the own email of the person. The shortest time comes first | One call answers "what do I wait for?" |
| UX-09 | done | `eidolon/mcp/questions.py:88`, `_result` | The second search of 20 sites asks 20 questions | One question with a box for each page, for "which pages are yours?" and for "which pages are gone?". For an unclear page, the answer "yours" is also the OK for it. WEB-03 ends the second question | 20 sites give one question |
| UX-10 | done | `eidolon/main.py`, new command `answer` | A client that cannot show a question sends the user to `eidolon optout`. It needs 56 searches and 80 typed lines before the first request | `eidolon answer` shows only the questions of the server that are open: the details, "yours?", the OK and "gone?" | 20 pages need three answers |
| UX-11 | done | `eidolon/main.py` | `eidolon --help` shows 21 options and none of the 7 commands | Real commands: `scan`, `answer`, `status` and `delete`. `eidolon` alone does `status` | `--help` names each command in at most 25 lines |
| UX-12 | done | `eidolon/commands.py` | A scan prints 285 lines, and ends with about 55 long links | End with the counts, the three worst leaks and the next command | A scan ends with at most 15 lines |
| UX-13 | done | `eidolon/report/` (1,106 lines) | The report has 10 sections, and one breach is in five of them. Its texts say "you" also for a person who agreed | One page: what is open, sent and gone, what did not run, and who got the data (USER-19). `status` is this page | No leak is in the page two times |
| UX-14 | done | `eidolon/skills/broker-optout/SKILL.md`, "After you send the form" | Two sites found no record with the values of the person. The skill names no state for this | Record `refused` with the reason `no record`. Correct the values with the user, and put the page into the next batch | `tests/agent_trial.py` has this case |
| UX-15 | done | The 33 playbooks with a search through Google | 33 of 56 searches use only Google. It shows other sites when it finds nothing, so it cannot prove that a page is gone | Find the search link of the site, without personal data. If the site has none, the second search opens the link of the page itself | Each of the 33 playbooks has its own search link, or the reason why not |
| UX-16 | done | Each text for the user | The code had 33 words for states, and one thing had several names. The leaks said "your" also for a person who agreed | Use only the words and the states of section 3. The report follows with UX-13 | `tests/snapshots/instructions.md` and the skill have no other word |
| UX-17 | done | `eidolon/core/details.py`, `eidolon/app/optouts.py`, `eidolon/skills/broker-optout/SKILL.md` | 48 of 63 playbooks need an email address, and 26 confirm by email. In the test runs the user had to open each link, and one link was too old when the person came online | The form asks if the AI client can read the mailbox. With a yes, a site that confirms by email needs no user, also if its link is short or is a code. The server gives the senders to search for. If no sender is known, these are the domains of the site. Without a connector, these sites go to the list | A test confirms 20 requests by email without the user. The run with a real mailbox is in TRY-01 |
| UX-18 | done | `eidolon/pipeline/matching.py:256`, `_broker` | Each page that the agent adds gets a question, also when the name, the middle name, the age and the city agree. I tried it with a rare and a common invented name. `_broker` looks only for facts that differ. The measure for the facts that agree exists (`strength` in `eidolon/pipeline/people.py`), but `_broker` does not use it | A page is clear when the name, the age and the city agree, nothing differs, and less than one other person in 100 fits. A clear page goes into the OK of UX-06 without a question. The user can also give the names of relatives. In the real run, 13 of 20 pages then need no question | In `tests/test_precision.py`, no page of an invented stranger is clear. A rare name needs no question, and a common name does |
| UX-19 | done | `eidolon/app/optouts.py:31`, `STEPS`, `eidolon/skills/broker-optout/SKILL.md` | In the test runs the user gave 18 go-aheads for single steps, and some forms without a check waited for the user | The run does only what needs nobody. A site that shows a check for a person, needs a call or refuses the agent goes to the list, and the run goes on. At the end, Eidolon says what it sent and what is on the list. The user can do the list later, or never | `tests/test_loop.py`: a run with 20 sites ends with two answers of the user, also when five sites need a check |

## 10. WEB - one browser

| ID | Status | Where | Finding and proof | Fix | Done when |
|---|---|---|---|---|---|
| WEB-01 | done | No code | On 2027-01-01, `--extension` of version 0.0.88 worked in the Chrome of the user, but only 17 of 28 pages opened. With a VPN, only 3 did. 5 sites showed a check for a person, `nuwber.com` blocked both pages, and 4 tabs closed before the page was there. In all, Chrome closed the tab on 8 sites. The program says that a frame of another extension can cause this. Each start needs a click of the user, and a start without the click leaves a dead tab. Opening, reading and clicking name the address, but a script or a failed load can leave it out. Can Playwright MCP work in the Chrome of the user (`--extension`) on the sites that stopped the built-in browser? Does each answer name the address of the page? | The same pages in an own profile of Playwright, without the extension: 20 of 28 opened, 6 showed a check, `nuwber.com` blocked both, no tab closed and no click was necessary. Open each link of the table below with an invented name, and each form of the list after it. Send nothing, and touch no check for a person. The user installs the extension | The answer is in this row, and USER-29 can be decided |
| WEB-02 | done | `.claude-plugin/plugin.json`, `docs/SETUP_CHECKLIST.md` section 5 | The user writes a JSON block with a full path and a file with values before the first request | The plugin brings a second server: the lock with a fixed version of Playwright MCP. Another client gets one JSON block for both servers | After the install, the browser opens without another setting |
| WEB-03 | done | `eidolon/relay.py`, `eidolon/guard.py` | Three locks check three different things: the server, the hook and `eidolon-browser`. The text of the skill must do the rest. `eidolon-browser` also asks for each search that needs typed text | `eidolon-browser` does the full check in each client. 1. It reads the address and the forms itself (SEC-06). 2. The model types a name, such as `{{email}}`, and the lock puts in the value. 3. Before the OK it puts in only the name, the city and the state, and only for a search of a playbook. Then a search that needs typed text goes from the list of the user back to the agent (`_step` in `eidolon/app/optouts.py`). 4. After the OK it puts in only the fields of the batch, on that site. 5. It refuses other typed text that is not in the playbook. 6. It hides the birth date, the street, the phone and the email in each answer, and refuses a picture of a full form. 7. At the second search it notes if the name is still on the page. The state "gone" needs this note and the result of the agent, and no answer of the user. While the skill runs, the client denies its other browsers and the shell: `disallowed-tools` did this in two test runs | Each step of SEC-03, SEC-04 and SEC-06 stops in Claude Code and in one other client |
| WEB-04 | done | `eidolon/guard.py`, `eidolon/skills/broker-optout/SKILL.md` | The hook and many rules of the skill do what the lock does | Remove the hook, `check_link` and these rules | `tests/agent_trial.py` gives the same numbers or better ones |
| WEB-05 | done | `eidolon/skills/broker-optout/SKILL.md`, `README.md` | The server and the lock check each step now. In its normal mode, Claude Code can ask before each new tool. The auto mode of the two test runs hid these questions | The skill names the tools of the server and of the lock in `allowed-tools`. This works only until the next message of the user. So the form and the OK are questions of the server, and not messages in the chat. The field takes these tools: on 2027-01-01, a trial run in the normal mode had no other permission for them | In the normal mode, a run on the invented site shows only the form and the OK |

### Search links that WEB-01 tested

These 10 sites stop the built-in browser with a check for a person.
So their playbooks still search with Google.
On 2027-01-01, WEB-01 opened each link in the own profile of Playwright, with a name that nobody has.
The words in braces are the ones of `sites/README.md`.

| Site | Link | Result |
|---|---|---|
| `americaexplained.org` | `https://americaexplained.org/name/{initial}/{slug}/` | 404. Nobody knows if a real name works |
| `floridaresidentsdirectory.com` | `https://www.floridaresidentsdirectory.com/name/{slug}/{city}` | Works: it says that it found nobody |
| `freepeoplesearch.com` | `https://freepeoplesearch.com/{last}/{first}/NY/`, with the state in capital letters | Sends the browser to `information.com`, with the name |
| `menstoppingviolence.org` | `https://www.menstoppingviolence.org/people/{slug}/` | Works: it says that it found nobody |
| `mylife.com` | `https://www.mylife.com/pub-multisearch.pubview?searchFirstName={first}&searchLastName={last}` | Works: it says that it found nobody |
| `nuwber.com` | `https://nuwber.com/name/{slug}/{state}/{city}` | Blocked |
| `peoplebyname.com` | `https://www.peoplebyname.com/people/{last}/{first}` | The site says that its list of people is retired |
| `publicrecord.com` | `https://publicrecord.com/people-finder/{slug}/` | Opens the first page of the site, without a search |
| `thisnation.com` | `https://www.thisnation.com/persons/{initial}/{slug}/` | 404. Nobody knows if a real name works |
| `veripages.com` | `https://veripages.com/name/{first}/{last}/NY/`, with the state in capital letters | 404. Nobody knows if a real name works |

WEB-01 saw the page of 9 of these 15 sites. `connecticutresidentdirectory.com`, `floridavoterdirectory.com`, `lookify.io`, `numlookup.com` and `voterrecords.com` still show a check, and `nuwber.com` blocks.
Their playbooks have no `checked` yet:
`anywho.com`, `connecticutresidentdirectory.com`, `floridavoterdirectory.com`, `localcrimenews.com`, `lookify.io`, `maxpreps.com`, `michiganresidentdatabase.com`, `mylife.com`, `numlookup.com`, `nuwber.com`, `patronview.com`, `people-search.org`, `realtyhop.com`, `voterrecords.com` and `yellowpagesdirectory.com`.

Three sites stopped the browser at their first page, and have no playbook: `njpropertyrecords.com`, `opengovwa.com` and `peoplesearchexpert.com`.

Three more playbooks keep Google for another reason.
`findaneighborhood.com` searches only by address, and no site gets the address before the OK.
`profile.systems` and `xlek.com` are `broken`: the first one now opens Spokeo, and the second one does not answer.

## 11. TRY - the trial

| ID | Status | Who | Task | Done when |
|---|---|---|---|---|
| TRY-01 | user | The next person | Do one full run as a new user who installs Eidolon, and use only the product, in the normal mode of Claude Code. The person agrees, and gives the details one time. The requests use the mailbox of UX-17. Measure the minutes of the user, the questions, the tokens, the requests and the values that the model types | The numbers are in this row |
| TRY-02 | user | The first person | Record the requests in the loop, because it has none of them. Then search again: the seven sites that are gone from the evening of 2026-12-31, and the 11 sites with a repeated request from 2027-01-03. Three sites got no request: they show if pages also go without one | Each site has a result: gone, still there or unknown |
| TRY-03 | later | The next person | After TRY-01. Search again after the waiting time of each playbook | Each site has a result |
| TRY-04 | user | The user | Compare the numbers with the gate in section 4, and decide | The direction stays, or it changes |
| TRY-05 | later | The playbooks | After TRY-01. The sender is unknown for 21 of 26 sites that confirm by email. The time of the link is unknown for 13 of 19 sites. The text of the confirmation is unknown for 40 of 63 sites. Only one playbook is proven. After each run, write what the sites showed, without personal data | Each site of the run has no gap |

## 12. DOC and REL - documents and the release

| ID | Status | Where | Finding and proof | Fix | Done when |
|---|---|---|---|---|---|
| DOC-01 | done | The last two sections of this file, `tests/test_playbooks.py:16`, `tests/test_skills.py:77` | Two tests read a work plan | Move the example to `eidolon/skills/eidolon/sites/README.md`. Remove the last section, because the skill has the same table | No test reads this file |
| DOC-02 | done | `README.md` (203 lines), `docs/SETUP_CHECKLIST.md` (168 lines) | Two documents have the setup. Eidolon knows the sender of only 5 of 26 sites | One readme for one way: install it, connect the mailbox, say one sentence, what you do, and what leaves your computer. The keys are in `.env.example`. Remove the checklist | A new person starts the first request in less than 5 minutes without a mailbox, with only the readme |
| DOC-03 | done | `CLAUDE.md` | About 8,300 of 18,200 characters are about a private tool of the user (RTK) and about paid services, most of them not in use. Each session reads them, and the file is public | Remove both parts. The global file of the user has RTK, and Git keeps the ideas | The file has less than 10,000 characters |
| REL-01 | later | `pyproject.toml`, `.claude-plugin/plugin.json`, `server.json` | After TRY-01 (USER-09). No version was released | Publish version 0.2.0 with a tag | The install with the tag starts the server |

## 13. SITE - more sites, and the open rows of the old plan

### More sites

On 2026-12-31 I compared our sites by domain with two public lists:

- [The directory of Optery](https://github.com/optery/optery-data-brokers-directory) has 639 sites and companies, and Eidolon now covers 250 of them.
- [The register of California](https://cppa.ca.gov/data_broker_registry/) has 631 data brokers. Each one has its sites, an email address and a privacy link.

| Group | Optery | Eidolon | Missing | Rows |
|---|---|---|---|---|
| Sites with a page of a person | 290 | 247 | 43 | SITE-105 to SITE-110, SITE-113, WEB-01 |
| Companies without such a page | 349 | 3 | 346 | SITE-111, SITE-112 |

More sites add no question: the user still has one form and one OK.
Each new check for a person and each unclear page goes to the list at the end (UX-19).
A run is a little shorter than before: for a person in New York, the agent has 62 searches, and it had 51.
After WEB-03, 8 more sites are one line of the list at the end: 7 search only with a phone number or an address, and the search of one is its form.
The field `states` leaves out the sites of other states: a person in California has 11 more searches.

4 of the 43 missing sites can still get a playbook: one waits for the user (SITE-113), and three wait for WEB-01.
The table below says why the others have none.
The visits also moved 7 sites to the companies.
The license of the directory does not fit ours (CC BY-NC-SA 4.0).
Copy no text and no table from it.
The directory also has 303 sites that need the link of a page from the person.
Eidolon takes such a link already, and the skill `search-removal` has the steps.

| ID | Status | Where | Finding and proof | Fix | Done when |
|---|---|---|---|---|---|
| SITE-105 | done | `covers` in `eidolon/skills/eidolon/sites/` | 22 of the missing sites belong to an owner that we know. For 18 of them, the directory names the form of this owner. The owner of `nevadaarrests.org` is a guess from its name. The register names 31 more sites of owners that we know. With `covers`, one request leaves them too, and a run gets no longer | Open the privacy page of each site, without personal data. If it leads to the form of the owner, add the site to `covers`. If it has its own form, write a playbook. If the first person has a page on one of these sites, search it again after the request of TRY-02. This proves `covers` | Each of the 53 sites is in a playbook, or the table says why not. The user said yes to each new `covers` |
| SITE-106 | done | New files in `eidolon/skills/eidolon/sites/` | 19 people-search sites have no playbook | Visit each site without personal data, as the skill `update-playbook` says, and write its playbook. If it shows no page of a person, move it to SITE-111 | Each site of the group is in a playbook, or the table says why not |
| SITE-107 | done | The same | 9 sites that show who has a phone number have no playbook | As SITE-106. A search there can need the phone number of the person. Then it waits for the OK (WEB-03) | Each site of the group is in a playbook, or the table says why not |
| SITE-108 | done | The same, and `site_links` in `eidolon/pipeline/look.py` | 26 sites show public records: voters (5), property (7), licenses and health workers (14). 10 of them have one owner and one structure | As SITE-106, with `steps_of` for the sites with one structure. A new field `states` says which sites have only people of one state, and nobody else looks there | Each site of the group is in a playbook, or the table says why not |
| SITE-109 | done | The same | 16 other sites have no playbook. Three of them look like companies without a page: `adstradata.com`, `atdata.com` and `thedatatrust.com`. The owner of `dexknows.com` is the one of `yellowpages.com` | As SITE-106 | Each site of the group is in a playbook, or the table says why not |
| SITE-110 | done | The same | For 13 sites the directory has no opt-out link. Some of them can be only an advertisement for another site | As SITE-106. If a site only leads to another site, write this in the table | Each site of the group is in a playbook, or the table says why not |
| SITE-111 | done | New file `companies.json` in `eidolon/data/`, new script in `bin/` | 346 marketing and sales companies show no page of a person, so nobody can search them. The register has 205 of them, and 371 brokers that Optery does not have | `bin/companies.py` makes one table from the [public file of the register](https://cppa.ca.gov/data_broker_registry/registry.csv): the name, the domain and the email address, with the day. It has 575 companies. No company gets a playbook | Each company of the table has an address and its source |
| SITE-112 | user | `eidolon/pipeline/leaks/brokers.py:35`, `deletion_request`, and the mail connector | The user decides first: one email for each of the 575 companies is 575 steps of the AI, and that can use a large part of a weekly limit. One email with 50 hidden receivers needs 12 steps, but more of them can go to spam. One letter can go to each company, and its text exists. 286 of the 408 brokers with 10 or more requests in a year did at least 95% of them. But some companies get a name and an email address that they do not have yet | The form has a box for the letters, and it is off. It also covers the sites that nobody can search first, such as `peoplewhiz.com`. If the person turns it on, the OK also shows the letter, the number of companies and the file with their names. The agent sends the letters with the mail connector after the requests to the sites. It sends them in groups, because Gmail stops at 500 emails in one day. A letter has only the name, the own email address and the state of the person. In California, DROP reaches the register, so only the other companies get a letter. For another person, a company can ask for a signed paper, so the first version is only for "This is me". `status` says who got a letter and who answered, and never says "gone". [Four states got a privacy law in 2026](https://www.multistate.us/insider/2026/10/28/twenty-four-states-now-have-comprehensive-consumer-privacy-laws): Alabama, Louisiana, Oklahoma and Vermont. Check if they go into `_DELETION_STATES` | With an invented mailbox, each company gets one letter. Nobody gets one while the box is off. No letter has another value |
| SITE-114 | later | `eidolon/data/companies.json` | 141 companies of the list of Optery are not in the register | Take the address from the privacy page of each one. Do it only if the letters of SITE-112 get answers | Each company has an address and its source |
| SITE-113 | done | New file in `eidolon/skills/eidolon/sites/` | `addresssearch.com` has no playbook. The built-in browser opens it only after the user says that they have the right to use it | Say yes or no. After a yes, visit the site without personal data, and write its playbook | The site is in a playbook, or the table says why not |

Sites that get no playbook:

On 2027-01-01 I opened each of these sites.
On none of them can a request remove a page of a person.

| Row | Sites | Why |
|---|---|---|
| SITE-105 | `backgroundhawk.com criminal.com criminaldatacheck.com instantcheckspy.com` | Their search opens TruthFinder, which the playbook of `peopleconnect.us` covers |
| SITE-105 | `inmatesearcher.com nevadaarrests.org recordspage.org recordsquarry.com sheriffsdepartment.net` | They have guides and lists of offices, or a search that finds nobody |
| SITE-105 | `thepublicindex.org` | It says that its results and requests belong to the sites that it links to |
| SITE-105 | `goodcar.com infopay.com wingmate.com` | Cars, the page of the company, and an app for coaches |
| SITE-105 | `northcarolinapublicrecords.org` | It is now Privacy Bee, a service for removals |
| SITE-105 | `family.me idstrong.com peoplepublicrecords.org sentinex.org` | They do not answer, or they are empty |
| SITE-106 | `dobsearch.com persopo.com publicrecordsnow.com searchusapeople.com truthviewer.com` | Their search opens a site that we cover: BeenVerified, TruthFinder, PeopleFinders, InfoTracer and PeopleSearcher |
| SITE-106 | `publicrecordcenter.com publicrecords.searchsystems.net` | They are lists of official sources |
| SITE-106 | `californiacriminalrecords.org freebackgroundcheck.org` | They have no search that works |
| SITE-106 | `open-public-records.com` | It has records of courts. It removes one only after a photo of an ID or an order of a court |
| SITE-107 | `confidentialphonelookup.com` | It shows only a map for a number |
| SITE-107 | `revealphoneowner.com` | It does not answer |
| SITE-108 | `healthgrades.com` | It shows only doctors, and it names no way to remove a page |
| SITE-108 | `njpropertyrecords.com opengovwa.com` | They stop the built-in browser with a check for a person. WEB-01 opens them |
| SITE-109 | `birdeye.com dexknows.com importkey.com mapquest.com` | They show companies, and no people |
| SITE-109 | `city-data.com uloop.com` | They show only what a member of the site writes |
| SITE-110 | `backgroundcheckme.org backgroundchecks.me backgroundchecks.org publicrecordscenter.org top4backgroundchecks.com` | Their search or their links open TruthFinder, PeopleLooker or BeenVerified, which we cover |
| SITE-110 | `newyorkpublicrecords.org oregonpublicrecords.org` | They are guides |
| SITE-110 | `processingbordeaux.org` | Its search for a number opens advertisements, and it says that it keeps nothing |
| SITE-110 | `publicrecordsreviews.com publicsrecords.com` | The first one does not answer, and the second one is now about bets |
| SITE-110 | `peoplesearchexpert.com` | It stops the built-in browser with a check for a person. WEB-01 opens it |
| SITE-113 | `addresssearch.com` | Its search finds nobody, not even for three common names, and shows advertisements for PeopleFinders and Intelius, which we cover |

These sites show no page of a person, so their row is now SITE-111:
`adstradata.com`, `atdata.com`, `dnb.com`, `heartbeat.ai`, `openpeoplesearch.com`, `propertyreach.com` and `thedatatrust.com`.

### Open rows of the old plan

| ID | Status | What is open | When |
|---|---|---|---|
| SITE-05 | user | `whitepages.com`: the steps after the first one need the link of a real page | With TRY-01 |
| SITE-12 | done | `mylife.com`: the form at `mylife.jotform.com` is in the playbook. The user does its human check. It is not known if "Verify Email" sends a code | - |
| SITE-15 | done | `nuwber.com`: on 2027-01-01 the site also refused the browser of Eidolon, with a full block and no check for a person. The user tries their own browser, or writes the email | - |
| SITE-83 | user | `anywho.com`, `freepeopledirectory.com`, `peoplewin.com` and `thatsthem.com`: the register says that Spokeo owns all four. It is not known if one request to `spokeo.com` removes their pages | With TRY-02 |
| OPEN-01 | user | Move the playbooks to a public repository of their own | The format is stable now. A new public repository needs the OK of the user |
| OPEN-02 | later | Make a small website from the playbooks, without tracking, for people without an AI client | After OPEN-01 |
| OPEN-04 | user | Try other AI clients, and write down what each one can do. On 2027-01-01 OpenCode started, but its free limit stopped two models before the first step. The user gives a client with a login or a paid model | Now |
| OPEN-05 | later | Try a model on the computer, for people who cannot send data to a company | After OPEN-04 |
| OPEN-07 | later | Translate the guide and the most important playbooks into Spanish. A native speaker checks them | After DOC-02 |
| AGENT-08 | later | Five large sites: the settings of a profile, and how to delete the account | After TRY-04 |
| AGENT-05 | dropped | A run that searches and prepares, and sends nothing | TRY-01 does this |

## 14. The errors that must never happen

| # | Error | What stops it now | What gets through | Row |
|---|---|---|---|---|
| E1 | A request removes the page of another person | An undecided page cannot get an OK. Only the user can answer, in the client or in the terminal | After UX-18, a stranger with the same name, age and city | UX-18 |
| E2 | The data of one person goes into the request of another person | One file for each person. Each change holds a lock for all programs, and starts from the disk | No known case | - |
| E3 | A request goes out without the OK of the user | `eidolon-browser` checks each step against the OK for the open site | A click on a page that is no form and has no clear word | - |
| E4 | A form sends to a false site | `eidolon-browser` reads the page, its form and its link before each step | A script of the page that sends the form to another site | - |
| E5 | A site gets a field outside the batch | The question shows the fields of the playbook, and `eidolon-browser` puts in only these | A box or a button that is not in the playbook | - |
| E6 | A site gets an ID number, a payment or a password | No playbook can name one. `eidolon-browser` types only the names of the details, the pages of the batch and the texts of the playbook | No known case | - |
| E7 | The site changed after the OK | A new version of the playbook needs a new OK | A new box on the page | - |
| E8 | The agent follows an order in a page or an email | Nothing. The locks limit the damage | The order | Section 17 |
| E9 | Eidolon says "gone", but the page is there | The sources must answer, and the browser notes if the page still has the name. Without this note, only the user confirms | The Google search of 11 sites | WEB-01 |
| E10 | The agent sees a leaked password | The server asks for each call. It refuses the call if it cannot ask | After the yes, the AI service gets the password too | CUT-03 |
| E11 | The agent sees the street of another person | No tool returns a street | The page in the browser shows it | Section 17 |
| E12 | A page of an unknown site gets into the list | `add_page` refuses it. Only the user can say that a link is from them | No known case | - |
| E13 | A site gets a wrong value of the person | Eidolon compares the birth date, the house number and the ZIP code with the pages, and asks the user before a request goes out. The question for the OK shows each value | A wrong value that the user does not see in the question | UX-06 |
| E14 | Eidolon scans a person who did not agree | The server and the terminal ask one time for each person. Without an answer, no scan starts | A wrong answer of the user | SEC-12, UX-03 |
| E15 | The agent opens the link of a false email | The browser opens only the sites of the playbooks without a question | No known case | - |

## 15. What is good and stays

- Eidolon has no telemetry, no model library and no database.
- A source that failed is never a source that found nothing.
- The program refuses private addresses, removes keys from error messages, and cleans the text of a page.
- No report and no tool shows a street, and the files have no password in plain text.
- No playbook can ask for an ID number, a payment or a password.
- A client without questions cannot give an OK for a batch.
- The programs make files that only the user can read.
- CI uses fixed versions of its actions.
- 1,440 tests pass, and `tests/test_precision.py` measures the matching with invented people.
- 63 playbooks cover 157 more sites, and each one has the date of its last check.

## 16. What not to do

- Do not let a model choose the sources, the values of a follow-up search, or the fix.
- Do not take a link or a receiver for a fix from the text of a stranger.
- Do not log results, and do not add telemetry or error reports.
- Do not add face recognition.
- Do not get around a check for a person, a bot protection or a limit of a site.
- Do not add a field without a default to an output or a finding.
- Do not add a type of finding that nobody sees.
- Do not add a database, a payment or a hosted service in this plan.
- Do not send test traffic to a host. The security app does that.
- Do not write a playbook from memory or only from a reference. Visit the site.
- Do not add a second way to do a thing. Replace the first one.

## 17. Limits that stay

- The agent can use the shell or another connector. The lock checks only its own browser.
- The provider of the model reads each page that the agent opens.
- The mail connector can read each email of the user. Only the skill limits it to the emails of the sites, and the model reads these.
- A person with a common name gets more questions, because more people fit.
- Somebody who uses the account of the user on the computer can read the files.
- A site can lie. Only a new search proves a removal, and the page can come back.
- Nobody can prove what a company without a page of the person did with a letter.
- An order in a page can confuse the agent. The locks limit the damage, but they do not stop the order.
- A site that sells data can learn a new fact from a form. So each request has only the necessary fields.
