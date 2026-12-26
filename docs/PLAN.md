# Eidolon - work plan

This file holds the result of the full code sweep of 2026-12-26.
One row in a task table is one task, and one task is one commit.

## 1. The goal

A scan gives one list of leaks, and each leak has a fix.
A skill tells the agent of the user how to do that fix, and only a new scan can mark a leak as closed.
All other work in this plan makes that list correct, private, simple or fast.

## 2. Rules

| Rule | Text |
|---|---|
| Decision | Do not give weight to development cost. Prefer correctness, then simplicity, robustness, scalability and maintainability. |
| Order | Do the phases in the order of table 3. A row that needs another row names it in "Needs". |
| Commit | One row is one commit on the branch `refactor/leak-list`. The same commit changes the status of the row. |
| Remote | Do not push, and do not open a pull request. |
| Check | `./bin/lint.sh && TEST_MODE=true uv run pytest -x -q` passes after each commit. |
| Bugs | Reproduce the bug first. Then write a test that fails, and fix the code. |
| People | Do live scans only on the user. Never answer "Is this you?" for the user. |

Status: `open` = not started, `done` = in a commit, `user` = the user must decide, `dropped` = not needed, with the reason.

Proof: `run` = a run on 2026-12-26 shows the problem, `read` = the code shows it, `measured` = a measurement shows it.

## 3. Phases

| # | Phase | Goal | Rows |
|---|---|---|---|
| 1 | REM | Remove what the product does not need, so that later work touches less code | 13 |
| 2 | ARC | One request, one file per person, one table of sources | 16 |
| 3 | BUG | No wrong results | 39 |
| 4 | SEC | Personal data stays private | 17 |
| 5 | LEAK | One list of leaks with fixes | 13 |
| 6 | SKILL | One skill for each type of fix | 10 |
| 7 | WHO | The results are about the right person | 4 |
| 8 | PERF | Fast scans | 6 |
| 9 | QA | Tests, CI and packaging | 6 |
| 10 | DOC | The documents agree with the code | 6 |
| 11 | USER | Decisions that only the user can make | 11 |

## 4. Decisions

| Topic | Decision | Reason |
|---|---|---|
| PDF | Remove it | An agent cannot use it, and it holds 863 lines of code |
| Record | The JSON file of a scan is the record. Markdown is made on request. | Four files per scan hold the same personal data |
| Output | `get_plan` returns one list of leaks, easiest fix first. Critical leaks come first. | The user can act on a leak, not on a report |
| Skills | One skill per type of fix. The data of each site is in a data file. | 36 broker sites need one procedure, not 36 |
| Closed | Only a new scan closes a leak | A site can say "removed" and keep the page |
| Shipping | One Claude plugin holds the MCP server and the skills. Other clients get the same steps as text. | One source for the steps |
| LangGraph | Replace it with a loop | The pipeline is a straight line of 12 steps, and the import takes 0.9 of 1.2 seconds |
| Local model | Remove it | It is off by default because it states wrong facts, and the MCP client writes text better |
| Risk score | Keep it, but fix its parts | Batch and company scans compare people with it |
| MITRE and AI training | Keep both as analysis, not as sources | They call no vendor |
| Broker search | The user opens the site in their own browser, and the agent records the page | No paid key, and no bypass of a bot protection |
| Old scans | A scan of an old version stays readable, or gives a clear error | The decisions of the user are in old scans |

## 5. REM - remove

| ID | Status | Where | Problem | Fix | Done when |
|---|---|---|---|---|---|
| REM-01 | done | `report/pdf.py`, `report/pdf_layout.py`, `report/pdf_sections.py`, `report/pdf_sections_actions.py`, `core/repository.py:60`, `core/runner.py:154` | The PDF is no use to an agent | Delete the PDF code, its fonts, its fields, `reportlab` and `pypdf`. Keep `assets/logo.png` for the README. | The package has no PDF code |
| REM-02 | done | `report/__init__.py:84` | A scan writes 4 files, and a crash leaves a broken JSON | Write only the JSON, through a temporary file. Make the Markdown and the technical text on request. | One file per scan, and `get_report` still gives each format |
| REM-03 | done | `pipeline/graph.py:66` | 12 steps in a line do not need a graph library | Use a loop. Remove `langgraph` and `langchain`. | The import of the pipeline takes less than 0.5 s |
| REM-04 | done | `analysis/prompts.py`, `analysis/digest.py`, `analysis/narrative.py:77`, `docker-compose.yml`, `bin/run.sh:111`, `config.py:90` | The local model is off by default and needs 600 lines of checks | Delete the model path, its checks, the Ollama service and `langchain-ollama`. The summary comes from the findings. | No model runs in a scan |
| REM-05 | done | `pyproject.toml:9` | `requests`, `aiohttp`, `chardet` and `pytest-asyncio` are not used. `httpx` is used by 24 modules and is not in the list. | Correct the list | Each import has its dependency, and each dependency has an import or a reason |
| REM-06 | done | `sources/shodan.py` | The `shodan` package does one GET request | Use the shared HTTP client | The package is not in `pyproject.toml` |
| REM-07 | done | `data/broker_domains.txt`, `data/platform_packages.json`, `tests/fixtures/broker_google_response.json`, `tests/fixtures/hibp_no_results.json` | No code reads these files | Delete them | Each data file and fixture has a reader |
| REM-08 | done | `config.py:11`, `core/state.py:60`, `core/state.py:78`, `core/findings.py` | Names that no code uses: `REQUIRED_VARS`, `SourceCoverage`, `coverage`, `tactic_id`, `data_known`, `RemovalHint` | Delete them | The dead-name scan finds none in `core/` |
| REM-09 | done | `sources/broker_scan.py`, `sources/ai_audit.py`, `sources/paste.py`, `sources/xposedornot.py`, `sources/whoxy.py`, `sources/hibp.py:28`, `sources/commoncrawl.py`, `sources/stealer.py:36` | Fields and functions that no code uses, such as `exposure_score`, `priority_optouts`, `action_items` and `risk_label` | Delete them, and the tests that test only them | The dead-name scan finds none in `sources/` |
| REM-10 | done | `report/builders.py:89`, `report/builders.py:187`, `report/json.py`, `report/sections.py`, `sources/privacy_url_lookup.py` | `_BAZZELL_DB`, `_build_actions`, `render_json`, `technical_titles` and `enrich_findings_context` have no caller | Delete them | The dead-name scan finds none in `report/` |
| REM-11 | done | `analysis/risk.py`, `report/model.py`, `core/state.py:331` | Two modules and one alias only give a second name to other code | Import from the real module | The modules and `PipelineState` do not exist |
| REM-12 | done | `pipeline/classify.py`, `mcp/server.py:387` | Code for an input form and a result form that no version writes now | Delete `_classify_bare` and the `*_result` fallback | One input form and one result form |
| REM-13 | done | `core/findings.py:8`, `core/batch.py:8`, `sources/base.py`, `core/egress.py` | Comments name tasks of an old plan, such as REFACTOR.5 and OPSEC.4 | Remove the names, and keep the reason | No tag of an old plan in the package |

## 6. ARC - structure

| ID | Status | Where | Problem | Fix | Done when |
|---|---|---|---|---|---|
| ARC-01 | done | `core/runner.py:157`, `core/runner.py:218`, `core/jobs.py:85`, `mcp/server.py:71`, `main.py:482`, `pipeline/classify.py` | 17 parameters are copied 5 times, then become text lines that a parser reads again | One typed `ScanRequest` with the checks of each field. The CLI, the MCP server and the pipeline use it. | No text protocol between the input and the pipeline |
| ARC-02 | done | `core/batch.py:41`, `core/batch.py:130` | A batch target permits 8 keys, and the batch has its own copy of the scan function | A batch target is a `ScanRequest` | A batch target permits each field of a scan |
| ARC-03 | done | `core/repository.py:122` | The file time orders the scans, so a decision on an old scan makes it the newest one (`run`) | Store the time of the scan in the scan | An answer to an old scan does not change the order |
| ARC-04 | done | `pipeline/earlier.py:17`, `pipeline/decisions.py`, `core/runner.py:327` | Decisions, known facts and the plan are lost when the user adds an identifier (`run`) | One file for each person or company: identifiers, what the user said, and the list of scans. Old scans are read once to fill it. | A scan with one identifier in common keeps the decisions |
| ARC-05 | done | `pipeline/graph.py:36`, `core/monitoring.py:36` | "Jane Doe, NY" is compared with "Jane Doe, CA" (`run`) | Compare with the last scan of the same person file. Needs ARC-04. | Two places give no comparison |
| ARC-06 | done | `core/assets.py:30` | A company gets the inventory of another company with the same name (`run`) | Find the company by a domain that both scans have. Needs ARC-04. | Two companies with one name have two inventories |
| ARC-07 | done | `core/runner.py:312` | `verify` uses the old permission and its old date, and does not compare with the scan that the user names | Use the new permission, and compare with the last scan of the person. Needs ARC-04. | The audit log has the new date |
| ARC-08 | done | `sources/broker_scan.py:138`, `sources/ny_corporations.py`, `sources/name_search.py`, `sources/places.py`, `utils.py` | Name and place helpers are private to a source, but 9 modules import them | Move them to `core/names.py` and `core/places.py` | No import of a private name from a source |
| ARC-09 | done | `core/registry.py:334`, `config.py:14`, `config.py:87`, `report/text.py` | The label, order, keys and variables of a source are in 4 tables | One table for the sources, and one for the variables | A new source needs one entry |
| ARC-10 | done | `core/registry.py:91` | 9 input builders differ only in the class name, and the kind "org" does nothing | One builder for each kind of input | The registry has no copy |
| ARC-11 | done | `sources/base.py:238`, `sources/base.py:319`, `core/state.py:16` | A typed output becomes a dict and a typed output again, in two envelopes | One envelope: `SourceResult` | `ToolResult` does not exist |
| ARC-12 | done | `sources/dehashed.py`, `sources/fastpeoplesearch.py`, `sources/truepeoplesearch.py`, `sources/whoxy.py`, `sources/courtlistener.py:103`, `sources/opencorporates.py:47`, `sources/commoncrawl.py`, `sources/numverify.py` | 8 classes repeat the key check of the base class | Delete the copies | `requires` is the only key check |
| ARC-13 | done | `sources/state_registers.py:70`, `sources/phone_registers.py:45`, `sources/places.py:42` | 900 lines of data are in the code, and two datasets are listed twice | Move the data to `data/registers.json`. Add who holds each register, and what a person can do. | The public-record skill can read the owner of each register |
| ARC-14 | done | `core/findings.py:450` | The types and the merge rules are in one module | Move the merge rules to `core/merge.py` | `findings.py` has only types |
| ARC-15 | done | `core/state.py:263`, `core/state.py:367` | `analysis_result` is a dict, although a type for it exists | Use the type | No string key reads the analysis |
| ARC-16 | done | `sources/mitre.py`, `sources/ai_audit.py`, `sources/privacy_url_lookup.py` | Three modules in `sources/` ask no source. The AI audit never finds a result: no account source gives one of its 8 names. | Move them to `analysis/`. Remove the AI audit: the leak of an account names the AI setting of that site. | Each module in `sources/` asks a source |

## 7. BUG - wrong results

| ID | Status | Proof | Where | Problem | Fix | Done when |
|---|---|---|---|---|---|---|
| BUG-01 | done | run | `sources/ghunt.py:104` | GHunt 2.3.3 writes `PROFILE_CONTAINER`, and the parser reads `profile`. The name, the picture and the services are always empty. | Read the real layout | A file in the real layout gives the name |
| BUG-02 | done | run | `sources/ghunt.py:97` | An expired Google login gives "Not found" with the status ok | Give an error that names the login command | The source fails, and a leak does not close |
| BUG-03 | done | run | `pipeline/decisions.py:135`, `core/runner.py:327` | "Not mine" removes a result forever, also when the user changes the answer | The last answer counts, and the result comes back | An answer can change in the CLI and in MCP |
| BUG-04 | done | run | `sources/broker_scan.py:138`, `core/runner.py:127` | "Missisipi" becomes Michigan, "Ontario" becomes "on", and a line break in the state adds a decision | A word that is close to a state of the USA gives an error with the correct name. Another region stays, and no US source uses it. | A typo gives an error before the scan |
| BUG-05 | done | run | `core/runner.py:45`, `sources/libphonenumber.py:59`, `pipeline/correlate.py:42` | "020 7946 0958" becomes +02079460958, and a leaked copy of the own number starts a new search | One function that uses the library `phonenumbers` | An invalid number gives an error, and one number has one form |
| BUG-06 | done | run | `sources/libphonenumber.py:43` | The types mobile and landline are exchanged | Use the names of the library | A UK mobile number gives "mobile" |
| BUG-07 | done | read | `sources/blackbird.py:106` | A failed Blackbird run reads as "no accounts" | Give an error | The source fails |
| BUG-08 | done | read | `sources/commoncrawl.py:244`, `sources/shodan.py:75`, `sources/libphonenumber.py:126` | A failed request reads as "found nothing" | Give an error, or a note for a partial answer | Each source fails when no request works |
| BUG-09 | done | run | `sources/apify.py:33`, `sources/broker_scan.py:238`, `sources/state_registers.py:1137`, `sources/ny_corporations.py:146`, `sources/commoncrawl.py:239`, `sources/fec.py:95`, `sources/sec.py:87` | A source that did not search gives the status ok | Give the status "skipped" with the missing input | The user sees which input a source needs |
| BUG-10 | done | run | `sources/_http.py:51`, `sources/hibp.py:113`, `sources/paste.py:140`, `sources/commoncrawl.py:112` | `Retry-After: 3600` stops a source for one hour, and "1.5" makes it fail. Four modules have their own retry. | One retry in `_http.py` with a limit | No other module waits |
| BUG-11 | done | run | `sources/dehashed.py:194` | A leaked record with two email addresses is dropped, and two passwords become one | Keep lists as lists | Such a record gives one finding per password |
| BUG-12 | done | read | `sources/dehashed.py:174`, `sources/crtsh.py:95`, `sources/whoxy.py:125`, `sources/courtlistener.py:117`, `sources/opencorporates.py:63`, `sources/fastpeoplesearch.py:74`, `sources/truepeoplesearch.py:83`, `sources/commoncrawl.py:55` | A limit cuts the answer, and the report does not say so | Add a note with the number of results that are missing | A cut answer has a note |
| BUG-13 | done | run | `sources/paste.py:109`, `sources/paste.py:51` | The number of email addresses in a paste reads as a number of passwords, and an unknown site gives a wrong link | Use the correct word and severity. Give a link only for a known site or a full link. | 139 addresses do not make a paste "high" |
| BUG-14 | done | run | `sources/courtlistener.py:19` | "Ann Lee" matches "Hannah Leeds v. Acme" | Compare full words | The test case gives no result |
| BUG-15 | done | read | `sources/public_records.py:105`, `sources/opencorporates.py:89`, `core/findings.py` | Court, company and register results lose the link to the record. The OpenCorporates link has the host two times. | Keep the link, the docket number and the dates | Each record has a link that a user can open |
| BUG-16 | done | read | `sources/opencorporates.py:63`, `sources/public_records.py:83` | Company roles have no name check and no place filter | Check the name, and ask for the state with `jurisdiction_code` | A result shows the full name |
| BUG-17 | done | run | `sources/hibp.py:62` | A fabricated breach is "confirmed" and "high" | Use the flags for fabricated, malware and spam lists | A fabricated breach is low, and the text says why |
| BUG-18 | done | run | `sources/xposedornot.py:62` | The year "0000" stops the source, and each date becomes January 1 | Keep the year as a year | No false day in a report |
| BUG-19 | done | run | `sources/stealer.py:182`, `sources/stealer.py:105` | A folder named "metadata" gives the malware "Meta", and the source ignores the User-Agent setting | Compare full path parts, and use the shared client header | The test path gives no family |
| BUG-20 | done | read | `sources/whoxy.py:190` | A domain with an unknown end date counts as expired | Count it as unknown | The report has no false expired domain |
| BUG-21 | done | run | `utils.py:62` | "okapi.com" contains "api." and loses its link | Compare the parts of the host name | The three test links are correct |
| BUG-22 | done | run | `pipeline/collect.py:85`, `pipeline/collect.py:98` | The username "hann" gets the parent "johanna.kim@example.com" | Compare full values, without upper and lower case | A result names its real origin |
| BUG-23 | done | run | `core/registry.py:163` | "info@example.com" starts a search for the username "info" | Do not derive a username from a role address | Role addresses give no username search |
| BUG-24 | done | run | `analysis/threat.py:68` | A leaked record without a password gives the threat "password in breach" | Test for a password or a hash | The test record gives no critical threat |
| BUG-25 | done | run | `analysis/facts.py:490` | The phone number that the user typed adds 5 points to the risk | Count only what a source found about the number | The number alone gives 0 points |
| BUG-26 | done | run | `analysis/remediation.py:109`, `analysis/remediation.py:252` | Without a place, a person gets GDPR advice. Each person gets CCPA advice, also outside California. | Use the place. Without a place, ask for it. | The advice names only the laws that apply |
| BUG-27 | done | run | `analysis/remediation.py:274` | The advice names 5 of 9 broker sites | Name each site | 9 sites give 9 lines |
| BUG-28 | done | run | `pipeline/hosts.py:138` | The top risks of a scope scan do not have OpenVAS issues and open services | Use the same function as the company scan | A critical issue is in the top risks |
| BUG-29 | done | run | `core/monitoring.py:50` | A finding that was not checked loses the fields of its type | Read it with its type | The next JSON has all fields |
| BUG-30 | done | run | `core/runner.py:304`, `mcp/server.py:148`, `mcp/server.py:421` | A scan of an old version gives a raw error in 5 tools | One clear error: "scan again" | Each tool returns an error text |
| BUG-31 | done | run | `main.py:455` | The CLI says that `--city` has no effect without `--name`, but the scan can find the name | Remove the warning | The place works with an email only |
| BUG-32 | done | run | `config.py:6`, `config.py:89` | A server that Claude Desktop starts cannot write to `output/`, and does not find `.env` | Use a folder in the home of the user when no folder is set. Read `.env` from the working folder and from that folder. | A scan from the folder `/` works |
| BUG-33 | done | run | `sources/state_registers.py:1119`, `pyproject.toml:7` | The code does not start on Python 3.11, but the package permits it | Require Python 3.12, also in mypy, black and tox | The package does not install on 3.11 |
| BUG-34 | done | read | `pipeline/company.py:167` | Many threads change the same dicts without a lock | Change them in one thread, or use a lock | A test with 100 names is stable |
| BUG-35 | done | read | `sources/holehe.py:72` | The hidden email and phone hints that a site shows are read, then lost | Add them to the finding: a stranger sees them too | The hint is in the leak list |
| BUG-36 | done | read | `sources/fastpeoplesearch.py:106`, `sources/truepeoplesearch.py:104`, `sources/broker_scan.py:182` | Each card of a people-search site has the confidence "high", also for a namesake, and a link can lead to another page | Start at "possible". The matching decides. | A namesake is not "high" |
| BUG-37 | done | read | `pipeline/schedule.py:134` | A source that fails in a follow-up search is not in the failed sources | Add it | The user sees each failure |
| BUG-38 | done | read | `bin/run.sh:93`, `bin/check.sh:129`, `bin/setup.sh:142` | The scripts read the old Compose format, print a command that does not exist, and fail without Ollama | Correct the scripts | The printed commands work |
| BUG-39 | done | read | `sources/numverify.py:5`, `sources/fastpeoplesearch.py:45` | The Numverify text says HTTP, but the code uses HTTPS, which the free plan can refuse. The FastPeopleSearch link has the wrong form. | Say what error 105 means. Correct the link. | The text and the code agree |

## 8. SEC - privacy and security

| ID | Status | Proof | Where | Problem | Fix | Done when |
|---|---|---|---|---|---|---|
| SEC-01 | done | run | `main.py:470`, `core/registry.py:189`, `sources/dehashed.py:182`, `sources/ghunt.py:98`, `sources/commoncrawl.py`, `core/logging.py:23` | Logs hold the email, the name and parts of vendor answers. The redaction function has no caller. | Remove each value of the target in one log filter, and log no vendor answer | A scan writes no identifier to the log |
| SEC-02 | done | run | `core/jobs.py:188` | The error of a job can hold an API key | Use `config.scrub` | The test key is not in the error |
| SEC-03 | done | run | `core/egress.py:145`, `sources/blackbird.py:84`, `sources/nmap.py`, `sources/nikto.py` | GHunt, Blackbird, Nmap and Nikto get all variables, also keys of other programs | Give only the variables that a program needs | A child process has no key |
| SEC-04 | done | run | `core/repository.py:54` | `get_report("*")` returns the report of some scan | Accept only 8 hex characters | "*" gives an error |
| SEC-05 | done | run | `sources/websites.py:67`, `pipeline/pictures.py:47` | A profile of a stranger can send the scan to a private address with a name such as `x.example.com` | One guard in `_http.py` that checks the resolved address | A name that points to 10.0.0.1 gets no request |
| SEC-06 | open | read | `pipeline/pictures.py:58` | A slow picture server holds the scan without a limit | A total time limit | A slow server costs at most 15 s |
| SEC-07 | open | run | `sources/dehashed.py:127` | The key of a finding holds 4 characters of the hash of the password, which helps to guess it | Use a hash with a random local key | The JSON holds no part of a plain hash |
| SEC-08 | open | read | `sources/apify.py:55` | The run has no time limit, and the data of the person stays in the Apify account | Set a limit, and delete the dataset after the read | The account holds no result |
| SEC-09 | open | read | `sources/blackbird.py:100`, `sources/ghunt.py:70` | Result files with personal data stay on the disk | Use a temporary folder that is always deleted | No file stays, also after a timeout |
| SEC-10 | open | read | `sources/base.py:116` | `TEST_MODE=true` gives invented data for a real person, without a mark | Put a mark in the scan, the plan and the report | Each output says "test data" |
| SEC-11 | open | read | `sources/websites.py:118`, `mcp/server.py` | Text that strangers write reaches the agent as if it is ours. It can hold instructions. | Cut it, mark it, and never take a link or a receiver for a fix from it | A test with an instruction in a profile shows the mark |
| SEC-12 | open | read | `fix.py:30`, `fix.py:131` | "Apply" clears GitHub fields and keeps no copy, and the default scan can be of another person | Save the old values, and add an undo. Ask when more than one person has a plan. | The old values can come back |
| SEC-13 | open | read | `core/repository.py` | No command deletes the data of a person | `eidolon delete`, for one scan, one person or an age | The files and the person file are gone |
| SEC-14 | open | read | `report/__init__.py:45` | File names hold the email or the name of the target | Use the date and the scan ID | A folder listing shows no person |
| SEC-15 | open | read | `mcp/server.py:432`, `core/authorization.py` | The audit log does not show who read the passwords | Log each call of `reveal_credentials` | The log has a line for each reveal |
| SEC-16 | open | read | `bin/setup.sh`, `bin/run.sh`, `docker-compose.yml` | The scripts install programs from the network without a question, and images have no fixed version | Ask first, and pin the images | No script installs without a yes |
| SEC-17 | open | read | `sources/maigret.py:95`, `bin/patch-ghunt.py`, `pyproject.toml:18` | The code patches two packages, and one of them has no fixed version | Pin `maigret`, and test that both patches still apply | A new version makes a test fail |

## 9. LEAK - one list of leaks

| ID | Status | Where | Task | Done when |
|---|---|---|---|---|
| LEAK-01 | open | `core/state.py`, new `core/leaks.py` | Add the types: leak, proof, fix. A fix names a skill, its inputs, and who does it. | The types have tests |
| LEAK-02 | open | new `pipeline/leaks.py` | Make leaks from the findings: one for each page, password and record, and one for each group of small results | Each kind of finding gives a leak, or a reason why not |
| LEAK-03 | open | `pipeline/closing.py`, `pipeline/paths.py` | With `hide`, use the paths: each change of the plan becomes a leak that names what a stranger finds | One list, with and without `hide` |
| LEAK-04 | open | `mcp/server.py:142` | `get_plan` returns the list: critical first, then easiest first | The output has the form in table 16 |
| LEAK-05 | open | `mcp/server.py:155`, `core/runner.py:344` | `update_plan` records done, not wanted, open again, mine and not mine | Each answer can change |
| LEAK-06 | open | `mcp/server.py`, `core/findings.py` | `add_page` records a page that the agent and the user found in the browser. The host must be in the list of brokers, or the user gives the link. | A page from the browser gives a leak with a fix |
| LEAK-07 | open | `report/builders.py:701`, `data/bazzell_brokers.json` | `get_plan` lists the places to look: the search page of each broker site for this name and place | The agent can open each link |
| LEAK-08 | open | `fix.py` | `eidolon fix` goes through the same list | The CLI and MCP show the same leaks |
| LEAK-09 | open | `report/builders.py`, `report/markdown.py`, `analysis/remediation.py` | The report shows the list. Remove the other advice: "What To Do", the broker list and the plan section. | Each fix is in the report one time |
| LEAK-10 | open | `mcp/server.py:48` | Add instructions for the server and annotations for the tools (read only, network, destructive) | A client can see which tool changes something |
| LEAK-11 | open | `mcp/server.py:337`, `mcp/server.py:521` | `scan_status` returns the skipped sources two times, and the passwords are cut out by a heading text | Hide the passwords in the data, not in the text | A new heading cannot show a password |
| LEAK-12 | open | `core/jobs.py` | Add a cancel tool, and forget old jobs | A scan can stop, and memory does not grow |
| LEAK-13 | open | `mcp/server.py:98` | The texts say "several minutes", but a scan takes about 25 seconds | The texts are correct |

## 10. SKILL - skills and plugin

Each skill has the same steps: show the proof, prepare the change, ask the user, do it, record it, set a date for the check.
The user does each login and each CAPTCHA.

| ID | Status | Where | Task | Done when |
|---|---|---|---|---|
| SKILL-01 | open | `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`, `.mcp.json` | A plugin with the MCP server and the skills of `eidolon/skills/` | `claude plugin validate .` passes |
| SKILL-02 | open | `eidolon/skills/confirm-identity/SKILL.md` | Ask the user which pages are theirs, the most important ones first | The answers are in the plan |
| SKILL-03 | open | `eidolon/skills/public-record/SKILL.md` | Say what stays public, what can change, and how to prevent the next record | Tested on the scan of the user |
| SKILL-04 | open | `eidolon/skills/broker-optout/SKILL.md` | Search the broker sites, record the pages, and fill the opt-out forms in the browser | Each site has its data in the data file |
| SKILL-05 | open | `eidolon/skills/profile-cleanup/SKILL.md` | Remove facts from a profile, change a username, and stop AI training | The skill names each fact and its page |
| SKILL-06 | open | `eidolon/skills/account-delete/SKILL.md` | Delete accounts that the user does not need | The link comes from the data file |
| SKILL-07 | open | `eidolon/skills/search-removal/SKILL.md` | Ask Google to remove a result, and stop archive copies | The skill has the official forms |
| SKILL-08 | open | `eidolon/skills/breach-response/SKILL.md` | Clean the computer, change passwords, turn on 2FA, freeze the credit | The order is correct for stolen logins |
| SKILL-09 | open | `mcp/server.py` | `get_steps` returns the text of a skill to clients without plugins | The text is the same file |
| SKILL-10 | open | `tests/test_skills.py` | Test the skills: the header, the names of the tools, and one skill for each fix | A wrong tool name makes a test fail |

## 11. WHO - the right person

| ID | Status | Proof | Where | Problem | Fix | Done when |
|---|---|---|---|---|---|---|
| WHO-01 | open | read | `sources/dehashed.py`, `pipeline/people.py` | The name in a leaked record is not used to compare people | Add it to the facts | A leak with another name does not lift a stranger |
| WHO-02 | open | read | `core/findings.py:471` | Two sources that copy one list count as two proofs | Give each source its origin, and count an origin one time | HIBP and XposedOrNot count as one |
| WHO-03 | open | read | `tests/` | No number says how often the matching is right | A test set of invented people with known answers, and a lower limit for precision and recall | The test prints both numbers |
| WHO-04 | open | measured | `pipeline/closing.py:311` | The scan of the user has 77 pages that are not sure, in no useful order | Ask first about the pages that open the most paths | The first question has the most effect |

## 12. PERF - speed

| ID | Status | Proof | Where | Problem | Fix | Done when |
|---|---|---|---|---|---|---|
| PERF-01 | open | measured | `sources/_http.py:169` | Each request makes a new client, which costs 11 ms of CPU time | Share the TLS settings and the connections | A client costs less than 1 ms |
| PERF-02 | open | run | `core/egress.py:128` | A pause for one vendor stops all vendors (0.95 s in the test) | Wait outside the lock | Vendor B does not wait for vendor A |
| PERF-03 | open | measured | `core/state.py:259` | The JSON holds the findings two times: 77 of 196 KB | Store them one time | The file of the user is 40% smaller |
| PERF-04 | open | measured | `core/repository.py:100` | `list_scans` reads each file fully, 4 or more times in a scan | Read the person files. Needs ARC-04. | A scan reads each old file at most one time |
| PERF-05 | open | read | `sources/github.py`, `sources/name_search.py` | GitHub permits 60 requests per hour without a token | An optional `GITHUB_TOKEN` | With the token, the limit is 5,000 |
| PERF-06 | open | measured | `core/registry.py:27` | Each command imports each source | Import a source when it runs | `eidolon --help` takes less than 0.3 s |

## 13. QA - tests, CI and packaging

| ID | Status | Where | Task | Done when |
|---|---|---|---|---|
| QA-01 | open | new `.github/workflows/ci.yml` | Run the check on each push, with Python 3.12 and 3.13 | The file is valid |
| QA-02 | open | `tox.ini`, `setup.cfg`, `pyproject.toml:33` | One place for the lint settings and the test packages. The old files name 4 modules that do not exist. | `tox.ini` is gone |
| QA-03 | open | `.env.example`, `config.py` | A test that each variable is in `.env.example`, with no old one (`DEHASHED_EMAIL`) | The test passes |
| QA-04 | open | `tests/test_mcp.py` | A test that starts the MCP server as a program and uses it: scan, plan, answer, verify | The test uses the real protocol |
| QA-05 | open | `server.json` | The license is AGPL-3.0, not MIT. The text names a PDF and 6 of 12 tools, and a wrong variable. | The file agrees with the code |
| QA-06 | open | `Dockerfile` | Remove what the image does not need after phase 1 | The image has no PDF fonts and no model code |

## 14. DOC - documents

| ID | Status | Where | Task | Done when |
|---|---|---|---|---|
| DOC-01 | open | `README.md` | Describe the leak list, the skills and the plugin. State that a cloud model reads what the MCP tools return. | No PDF, no LangGraph, no Ollama |
| DOC-02 | open | `CLAUDE.md` | Correct the stack, the tools, the output and the project tree | Each path in the file exists |
| DOC-03 | open | `docs/SETUP_CHECKLIST.md:80` | The commands fail, because two required flags are missing | Each command works |
| DOC-04 | open | `docs/ROADMAP.md`, `docs/osint_agent_models_and_fixtures.md` | Both describe a version that does not exist | The files are gone, and Git keeps them |
| DOC-05 | open | `drive-plan.sh` | The script counts checkboxes, and this plan has tables | It counts the rows with the status open |
| DOC-06 | open | `scope.example.toml`, `.env.example` | Check the comments against the code | Each option exists |

## 15. USER - decisions of the user

| ID | Status | Topic | Question | Recommendation |
|---|---|---|---|---|
| USER-01 | user | `sources/nmap.py:134`, `spoof_ip` | The Nmap option sends packets with a false source address. Does it stay? | Remove it. No fix for a leak needs it, and it can harm the owner of the false address. |
| USER-02 | user | `pipeline/staff.py` | A company scan can scan up to 20 people of the staff. Must each person agree first? | Yes. Ask for a list of people who agreed. |
| USER-03 | user | `sources/fastpeoplesearch.py`, `sources/truepeoplesearch.py` | Scrapfly gets around the bot protection of two sites. Does it stay? | Remove both when the browser search works |
| USER-04 | user | `APIFY_SEND_SCRAPFLY_KEY` | The option gives your Scrapfly key to the author of the Apify actor. Does it stay? | Remove it with USER-03 |
| USER-05 | user | `pipeline/people.py:191` | The match uses one fixed share for each first name. A list of the US government has real numbers. May I download it? | Yes. It makes a rare first name count more. |
| USER-06 | user | Fixtures | Recorded answers of paid vendors need calls with your keys. May I do them? | Yes, for your own email address only |
| USER-07 | user | Resume of a scan (REVIEW.1) | The old plan wants a stopped scan to continue | Drop it. A scan takes about 25 seconds. |
| USER-08 | user | Token for a hosted server (BLIND.4) | The old plan wants a login for a server in a cloud | Wait until you want a hosted version |
| USER-09 | user | Version and release | The version is still 0.1.0. When do you publish? | 0.2.0 after your review of this branch |
| USER-10 | user | GitHub "apply" | Only a test copy of GitHub was used. A real test changes your profile. | Try it with one field on your account |
| USER-11 | user | California DROP | One request to the state of California removes a person from each registered broker. It is for residents only. | Add it to `broker-optout` as the first step for people in California |

## 16. The output of `get_plan`

```json
{"id": "a1b2c3",
 "leak": "A stranger who knows your username can find your home address",
 "proof": [{"text": "GitHub shows your name and city", "url": "https://github.com/..."},
           {"text": "Spokeo lists that name with your address", "url": "https://www.spokeo.com/..."}],
 "is_it_you": "confirmed",
 "status": "open",
 "severity": "high",
 "fix": {"skill": "broker-optout",
         "title": "Ask Spokeo to remove your page",
         "inputs": {"site": "Spokeo", "page": "https://...", "form": "https://www.spokeo.com/optout"},
         "done_by": "agent, after your OK"},
 "check_on": ""}
```

| Status of a leak | Meaning |
|---|---|
| open | The fix is not done |
| undecided | The page can be about another person: ask the user |
| done | The user did the fix, and a new scan must prove it |
| closed | A new scan did not find it, and its sources answered |
| unchecked | A source did not answer, so the state is unknown |
| accepted | The user does not want to change it |

## 17. Kind of finding and skill

| Finding | Skill | Note |
|---|---|---|
| BrokerExposure | broker-optout | A page on a people-search site |
| Account that shows facts | profile-cleanup | Name, place, employer, contact, links |
| Account with only an email address | account-delete | One group, because it shows no facts |
| Account that is not sure | confirm-identity | The user answers first |
| GoogleFootprint | profile-cleanup | Name, picture, reviews |
| Account on a site that trains AI | profile-cleanup | The setting that stops AI training |
| Breach, Credential, Paste | breach-response | Passwords first, then the rest as one group |
| InfostealerLog | breach-response | Clean the computer before a new password |
| PersonRecord, CourtRecord, CorporateRecord | public-record | Most of them stay public |
| phone_record, phone_complaints | public-record | A register shows the number |
| footprint_element (PGP) | public-record | A key server can hide an address |
| registered_domain | public-record | WHOIS privacy at the registrar |
| web_presence | search-removal | Copies in an archive |
| Subdomain, ExposedHost, Vulnerability, StaffLeak | none | Company scans keep their own report |

## 18. Sources

| Source | Key | Finds | Rows |
|---|---|---|---|
| hibp | HIBP_API_KEY | Breaches | BUG-10, BUG-17 |
| xposedornot | none | Breaches | BUG-18 |
| paste | HIBP_API_KEY | Pastes | BUG-10, BUG-13 |
| dehashed | DEHASHED_API_KEY | Leaked records | BUG-11, BUG-12, SEC-07, WHO-01 |
| stealer, stealer_username | none | Logins that malware stole | BUG-19 |
| staff_logins, staff_breaches | HUDSONROCK_API_KEY, HIBP_API_KEY | Leaks of a company | USER-02 |
| holehe | none | Accounts by email | BUG-35 |
| email_apis | none | Accounts by email, 5 sites | - |
| blackbird | none, only in Docker | Accounts by email, 16 sites | BUG-07, SEC-09 |
| maigret | none | Accounts by username | SEC-17 |
| username_apis | none | Accounts by username, 13 sites | - |
| name_search | none | GitHub, Stack Overflow, ORCID | PERF-05 |
| websites | none | 23 possible personal sites | SEC-05, SEC-11 |
| github | none | Profile and commits | PERF-05 |
| gravatar, pgp | none | Profile, names | - |
| ghunt | Google login | Google profile | BUG-01, BUG-02 |
| broker_scan: apify | APIFY_API_TOKEN, APIFY_ACTOR_ID | Broker pages | BUG-09, SEC-08, USER-04 |
| broker_scan: fastpeoplesearch, truepeoplesearch | SCRAPFLY_API_KEY | Broker pages | BUG-36, USER-03 |
| public_records: courtlistener | COURTLISTENER_API_TOKEN | Federal court cases | BUG-14, BUG-15 |
| public_records: opencorporates | OPENCORPORATES_API_KEY | Company roles | BUG-15, BUG-16 |
| public_records: ny_corporations | none | New York companies | BUG-09 |
| state_registers | none | Registers of 23 states and one national register | ARC-13, BUG-33 |
| fec | FEC_API_KEY, optional | US election donations | BUG-09, BUG-15 |
| sec | none | US company filings | BUG-09 |
| phone: libphonenumber, numverify | NUMVERIFY_API_KEY, optional | Type and carrier | BUG-05, BUG-06, BUG-39 |
| phone_registers | none | 11 registers and FCC complaints | ARC-13 |
| whoxy | WHOXY_API_KEY | Domains by email | BUG-12, BUG-20 |
| commoncrawl | none | Archive copies of pages | BUG-08, BUG-10 |
| shodan | SHODAN_API_KEY, optional | Open services | BUG-08, REM-06 |
| nvd, cve_org | NVD_API_KEY, optional | Known flaws | - |
| crtsh, crtsh_org, certspotter, hostsearch, dns, rdap | none | Company names and addresses | BUG-12 |
| nmap, nikto, openvas | GVM_PASSWORD for OpenVAS | Tests of permitted hosts | SEC-03, USER-01 |

## 19. MCP tools

| Tool | Decision | Rows |
|---|---|---|
| scan_target | Keep, with the typed request | ARC-01, LEAK-13 |
| scan_batch | Keep, with the typed request | ARC-02 |
| scan_company, scan_scope | Keep | LEAK-10 |
| scan_status | Keep, with one list of skipped sources | LEAK-11 |
| list_scans | Keep | PERF-04 |
| get_plan | Change: one list of leaks | LEAK-04 |
| update_plan | Change: each answer can change | LEAK-05 |
| verify_plan | Keep | ARC-07 |
| add_page | New | LEAK-06 |
| get_steps | New | SKILL-09 |
| cancel_scan | New | LEAK-12 |
| get_report | Keep, made on request | REM-02, LEAK-11 |
| reveal_credentials | Keep, with an audit line | SEC-15 |
| get_evidence | Keep | BUG-30 |

## 20. Dependencies

| Package | Decision | Package | Decision |
|---|---|---|---|
| langgraph, langchain | Remove (REM-03) | pydantic, python-dotenv | Keep |
| langchain-ollama | Remove (REM-04) | phonenumbers, pillow | Keep |
| requests, aiohttp, chardet | Remove (REM-05) | dnspython, tldextract | Keep |
| shodan | Remove (REM-06) | structlog, mcp | Keep |
| reportlab, pypdf | Remove (REM-01) | holehe, ghunt | Keep |
| pytest-asyncio | Remove (REM-05) | maigret | Keep, fixed version (SEC-17) |
| httpx | Add (REM-05) | apify-client | Keep until USER-04 |

## 21. What not to do

- Do not let a model choose the sources, the values of a follow-up search, or the fix.
- Do not take a link or a receiver for a fix from the text of a stranger.
- Do not log results, and do not add telemetry or error reports.
- Do not add face recognition.
- Do not get around a CAPTCHA or a bot protection in a new source.
- Do not add a field without a default to an output or a finding.
- Do not add a type of finding that no consumer shows.
- Do not make a second type for the origin of a finding: `Provenance` holds it.
- Do not add a database, payment or a hosted service in this plan.
