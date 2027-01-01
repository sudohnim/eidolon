<p align="center">
  <img src="assets/logo.png" alt="Eidolon" width="160">
</p>

<!-- mcp-name: io.github.sudohnim/eidolon -->

# Eidolon

Eidolon shows what strangers can find about you, and helps you to remove it, one leak at a time.
It runs on your computer.
It works in Claude as a plugin, in each other MCP client, and on the command line.

## What it does

1. **Scan.** It searches breaches, accounts and public registers for your email, phone, name or username. You open the people-search sites in a browser, because they refuse a program.
2. **List the leaks.** You get one list. The critical leaks come first, then the leaks with the easiest fix. Each leak has its proof and one fix.
3. **Fix.** Each type of fix has a skill: the steps that Claude does with you. You approve each change, and you do each login and CAPTCHA.
4. **Verify.** Only a new scan closes a leak.

More about the scan:

- It rates each result as confirmed, probable, possible or unverified. A result that is only possible is not yours before you say so.
- It keeps you apart from other people with your name. Facts such as an old city or an employer help, and no source gets them.
- It shows how a stranger gets from what they know to what you hide, and the easiest changes that stop it.
- It finds accounts on sites that can train AI on your posts, and gives the setting that stops it.
- It searches free public registers: election donations, property owners, licenses and public payrolls in 22 US states, and health providers in all states. US law does not allow the use of federal donor data for sales or to ask for donations.
- It tells you which sources it did not search, and why. A source without its key is not a source that found nothing.

## What leaves your computer

- A source gets only the identifier that it searches for, such as the email or the name. The report lists the hosts of each source, but not the hosts of the profile pictures and not the sites that Maigret and Blackbird check.
- **In an MCP client, the model of the client reads what the tools return.** With Claude, the leaks and the reports go to Anthropic. Your details go there only after your OK for a request, and only those that its form needs. Leaked passwords do not: only `reveal_credentials` returns them, and only after your yes.
- The command line sends nothing to a model.
- Eidolon has no telemetry.

## Install

Python 3.12 or later and [uv](https://docs.astral.sh/uv/) are necessary.
No API key is necessary. The [setup guide](docs/SETUP_CHECKLIST.md) lists the keys, their price and what each one adds.

### Claude Code: the plugin

```
/plugin install eidolon --marketplace sudohnim/eidolon
```

The plugin has the MCP server and the skills.
Then say "scan my email" or "what can strangers find about me?".
To add keys, write them in `~/.eidolon/.env`.

### Claude Desktop and other MCP clients

```json
{
  "mcpServers": {
    "eidolon": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/sudohnim/eidolon", "eidolon-mcp"],
      "env": { "HIBP_API_KEY": "..." }
    }
  }
}
```

For a local clone, use `"command": "uv"` and `"args": ["run", "--directory", "/absolute/path/to/eidolon", "eidolon-mcp"]`.
A client without the skills gets the same steps from the tool `get_steps`.
For the opt-outs, put `eidolon-browser` in front of its browser: see [the checklist](docs/SETUP_CHECKLIST.md).

| Tool | What it does |
|---|---|
| `start` | Asks you for all details in one form |
| `scan_target` | Starts a scan of one person |
| `scan_batch` | Starts a scan of several people |
| `scan_status` | Shows if a scan is done |
| `get_plan` | Gives the leaks of a person |
| `get_steps` | Gives the steps of a fix |
| `check_link` | Says if a link in an email leads to the site |
| `next_step` | Gives the next step of the requests, a few sites at a time, with the steps of each playbook |
| `status` | Shows what waits for you, and until when |
| `approve` | Asks you one question for all pages: which requests can go, which pages are yours, which are gone, and which detail is missing or wrong |
| `record` | Records what happened on the sites, many in one call, and gives the next step |
| `update_plan` | Records your answers and the changes that you made |
| `add_page` | Records a page that you found in a browser |
| `verify_plan` | Scans again, and closes the leaks that are gone |
| `get_report` | Gives the full report |
| `reveal_credentials` | Gives your leaked passwords |

### Command line

```bash
git clone https://github.com/sudohnim/eidolon && cd eidolon
uv sync
install -m 600 .env.example .env    # your keys: each one is optional

# scan yourself from the CLI
uv run eidolon --email you@example.com --authorized-by "you" --reason "self"

# a name needs a place; a username that you use finds more accounts
uv run eidolon --name "Your Name" --city Queens --state NY --username yourhandle --authorized-by "you" --reason "self"

# tell the scan which results are yours; later scans remember it
uv run eidolon --name "Your Name" --city Queens --state NY --mine https://github.com/yourhandle --not-mine "1 Oak St, Queens, NY" --authorized-by "you" --reason "self"

# facts tell you apart from people with your name; no source gets them
uv run eidolon --name "Your Name" --city Queens --state NY --employer "Acme" --school "Queens College" --past-place "Reno, NV" --relative "Ada Name" --middle-name Q --birth-date 1990 --authorized-by "you" --reason "self"

# also look up a company that you confirm is yours
uv run eidolon --name "Your Name" --state NY --org "Your Company LLC" --authorized-by "you" --reason "self"

# how does a stranger get from your username to your address?
uv run eidolon --name "Your Name" --state NY --username yourhandle --from yourhandle --hide address --authorized-by "you" --reason "self"
uv run eidolon start          # give or correct all details in one form
uv run eidolon fix            # go through the leaks, one at a time
uv run eidolon fix --all      # also change the answers that you gave
uv run eidolon optout         # leave the people-search sites, one step at a time
uv run eidolon optout --due   # for a daily job: only show what is left, and what waits for you
uv run eidolon optout --results > ~/Downloads/results.csv   # sites, results and dates, without personal data
uv run eidolon mail-filter --to optouts@example.com > ~/Downloads/filters.xml   # forward only the mail of the sites
uv run eidolon verify         # scan again, and show which leaks are closed
uv run eidolon verify --due   # for a daily job: scan only when a change is due

# print the report of the last scan
uv run eidolon report
uv run eidolon undo           # write the old values of your GitHub profile again

# delete all data of a person; each of these commands takes the name or the id of a person
uv run eidolon delete "Your Name"
```

`./bin/run.sh` runs the same scan in Docker, with Blackbird.

## Run it on a schedule

The sites buy new data, so a page can come back.
A search each 4 months is sufficient.

`eidolon optout --due` shows what is left, and what waits for you.
It asks nothing, starts no scan and sends nothing, so a daily job of your computer can run it as a reminder.

Claude Code can also do the searches without you:

```bash
EIDOLON_UNATTENDED=true claude -p "/eidolon:broker-optout Do the searches that are due" --max-turns 100 --allowedTools "Skill,mcp__plugin_eidolon_eidolon,mcp__playwright"
```

- `EIDOLON_UNATTENDED` is the lock: the server and the hook refuse each step that sends, decides or confirms, also if a page asks for it.
- `--max-turns` is the limit: the run ends there, and the next one continues.
- `mcp__playwright` is your browser server. Write the name of yours.

These must be on at that time: the computer, not asleep, the browser with a visible window, and the login of Claude Code.
Many sites refuse a program, and the run leaves those for you.
Then run `eidolon optout`, or say "continue the opt-outs", and give your answers.

## The skills

| Skill | Leak |
|---|---|
| `close-leaks` | All of them, one after the other. Only you can start it: `/eidolon:close-leaks` |
| `confirm-identity` | A page or a record that can be about you or about another person |
| `breach-response` | A leaked password, or a login that malware copied |
| `broker-optout` | An entry on a people-search site |
| `profile-cleanup` | A public profile that shows a private fact |
| `account-delete` | An old account that you do not need |
| `public-record` | An entry in a public register |
| `search-removal` | A page about you in a search engine or an archive |
| `update-playbook` | None. It corrects the steps for a people-search site when its form changed |

## Your data

- Each person has one folder: `output/people/<id>/`. It has one JSON file for each scan, and what you said: which results are theirs, which changes are done, and each request to a site. A later scan uses it.
- The details of the person are in `details.toml` there. You can change this file.
- The folder also has the old values of a GitHub profile before a change.
- `output/` is in a clone with a `.env` file, and in `~/.eidolon/` in all other cases. `RESULTS_OUTPUT_PATH` changes it.
- No name of a file or a folder shows the person. Passwords in the files are masked.
- The files in `output/` have the full addresses. No report and no tool shows a street: you see the city, the state and a mark.
- `output/audit.log.jsonl` records each scan: who was scanned, who started it, and why. No command deletes it.
- The command `delete` deletes the folder of a person, or with `--older-than` only the old scans.

## Intended use

Eidolon is for scanning **yourself**, or targets you are **explicitly authorized** to assess (a person who agreed). It surfaces real secrets, including plaintext passwords from breach dumps. **Do not use it to profile or surveil people without their consent.** You are responsible for complying with the terms of the data sources you configure and with applicable law.

A tool that finds your data also finds the data of another person.
The code is open, so anyone can remove a check from their own copy.
A check makes a wrong use harder, but it cannot prevent it.
This is what stops a wrong use today:

| Who | What they can do | What stops them |
|---|---|---|
| A violent ex-partner who knows a name and a city | Find pages that show a new address | No report and no tool shows a street. They can still open the pages, or read the files on their own computer. |
| The same person, with your phone or email | Find the accounts and the usernames that you use | Nothing |
| A thief who has your email address | See your leaked passwords | A paid key of DeHashed. With a key, nothing. |
| A person who has your computer | Read your scans and your answers | The login and the disk encryption of your computer. `eidolon delete` removes the folder of a person, but the audit log still says who was scanned. |
| An employer or a landlord | Check a person without their consent | The law of some places, such as the FCRA in the US. The tool stops nothing. |
| The author of a false page or email | Give orders to your AI agent, or send it to a false site | Nothing stops the order itself. Eidolon tells the agent that a page is only data, and it limits a wrong step. The server asks you for each batch, and `check_link` refuses a link outside the playbook. In Claude Code, the skill `broker-optout` has a hook. It asks you before another site, and before each click and each typed text until you approve a batch. It refuses each script, except one that only reads the forms. The other skills have no hook. In another client, `eidolon-browser` does the same, if you put it in front of the browser. It also stops a form that sends to another site. |
| A person who changes a public playbook | Send the data of many people to a stranger | No playbook can ask for an ID, a payment or a password. The check of the project marks a new domain, link or field. GitHub asks for one review, but an administrator of the project can merge without it. |
| A helper of several people | Mix their data | One folder for each person, and one batch for each person |

If a person looks for you and you are not safe, talk to a help line before you change a page: a change can tell them that you know.
In the US, the [National Domestic Violence Hotline](https://www.thehotline.org) helps at any hour.

## License

[AGPL-3.0](LICENSE). If you run a modified version as a network service, you must offer users its source.

The playbooks in `eidolon/skills/broker-optout/sites/` have [CC0 1.0](eidolon/skills/broker-optout/sites/LICENSE): use them for anything, without a condition.
