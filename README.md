<p align="center">
  <img src="assets/logo.png" alt="Eidolon" width="160">
</p>

<!-- mcp-name: io.github.sudohnim/eidolon -->

# Eidolon

Eidolon shows what strangers can find about you, and helps you to remove it, one leak at a time.
It runs on your computer.
It works in Claude as a plugin, in each other MCP client, and on the command line.

## What it does

1. **Scan.** It searches breaches, data brokers, accounts, public registers and exposed hosts for your email, phone, name or username.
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

- A source gets only the identifier that it searches for, such as the email or the name. The technical report lists the hosts of each source, but not the hosts of the profile pictures and not the sites that Maigret and Blackbird check.
- **In an MCP client, the model of the client reads what the tools return.** With Claude, the leaks and the reports go to Anthropic. Leaked passwords do not: only `reveal_credentials` returns them, and only when you ask.
- The command line sends nothing to a model.
- Eidolon has no telemetry.

## Install

Python 3.12 or later and [uv](https://docs.astral.sh/uv/) are necessary.
No API key is necessary. The [setup guide](docs/SETUP_CHECKLIST.md) lists the keys, their price and what each one adds.

### Claude Code: the plugin

```
/plugin install eidolon --marketplace sudohnim/eidolon
```

The plugin has the MCP server and the seven skills.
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

| Tool | What it does |
|---|---|
| `scan_target` | Starts a scan of one person |
| `scan_batch` | Starts a scan of several people |
| `scan_company` | Finds what a company has online |
| `scan_scope` | Looks up the hosts in a scope file |
| `scan_status`, `cancel_scan`, `list_scans` | Show or stop the scans |
| `get_plan` | Gives the leaks of a scan |
| `get_steps` | Gives the steps of a fix |
| `update_plan` | Records your answers and the changes that you made |
| `add_page` | Records a page that you found in a browser |
| `verify_plan` | Scans again, and closes the leaks that are gone |
| `get_report`, `get_evidence` | Give the full report, and the source of each result |
| `reveal_credentials` | Gives your leaked passwords |

### Command line

```bash
git clone https://github.com/sudohnim/eidolon && cd eidolon
uv sync
cp .env.example .env        # each key is optional

# scan yourself from the CLI
uv run eidolon --email you@example.com --authorized-by "you" --reason "self"

# a name needs a place; a username that you use finds more accounts
uv run eidolon --name "Your Name" --city Queens --state NY --username yourhandle --authorized-by "you" --reason "self"

# tell the scan which results are yours; later scans remember it
uv run eidolon --name "Your Name" --city Queens --state NY --mine https://github.com/yourhandle --not-mine "1 Oak St, Queens, NY" --authorized-by "you" --reason "self"

# facts tell you apart from people with your name; no source gets them
uv run eidolon --name "Your Name" --city Queens --state NY --employer "Acme" --school "Queens College" --past-place "Reno, NV" --middle-name Q --birth-year 1990 --authorized-by "you" --reason "self"

# also look up a company or website that you confirm is yours
uv run eidolon --name "Your Name" --state NY --org yoursite.com --authorized-by "you" --reason "self"

# look up the open ports and possible CVEs of the hosts in a scope file
cp scope.example.toml scope.toml        # list your hosts, and the active tools
uv run eidolon --scope scope.toml --authorized-by "you" --reason "own hosts"

# find what a company has online, then look for changes each day
uv run eidolon --company "Example Inc" --domain example.com --every 24 --authorized-by "you" --reason "own company"

# the same, and test the hosts in your scope file with Nmap and Nikto
uv run eidolon --company "Example Inc" --domain example.com --scope scope.toml --authorized-by "you" --reason "own company"

# "staff" in the scope file adds the leaked data of the people in an email domain,
# and a personal scan of each one. Use it only with their consent or a contract.

# how does a stranger get from your username to your address?
uv run eidolon --name "Your Name" --state NY --username yourhandle --from yourhandle --hide address --authorized-by "you" --reason "self"
uv run eidolon fix            # go through the leaks, one at a time
uv run eidolon fix --all      # also change the answers that you gave
uv run eidolon verify         # scan again, and show which leaks are closed
uv run eidolon verify --due   # for a daily job: scan only when a change is due

# print the report of the newest scan
uv run eidolon report --format technical
uv run eidolon undo           # write the old values of your GitHub profile again

# delete all data of the person of a scan; the id is in the name of its file
uv run eidolon delete 1a2b3c4d --person
```

`./bin/run.sh` runs the same scan in Docker, with Nmap, Nikto and Blackbird.

## The skills

| Skill | Leak |
|---|---|
| `confirm-identity` | A page or a record that can be about you or about another person |
| `breach-response` | A leaked password, or a login that malware copied |
| `broker-optout` | An entry on a people-search site |
| `profile-cleanup` | A public profile that shows a private fact |
| `account-delete` | An old account that you do not need |
| `public-record` | An entry in a public register |
| `search-removal` | A page about you in a search engine or an archive |

## Your data

- Each scan is one JSON file. The folder is `output/` in a clone with a `.env` file, and `~/.eidolon/output/` in all other cases. `RESULTS_OUTPUT_PATH` changes it.
- The names of the files do not contain a person. Passwords in the files are masked.
- `output/subjects/` holds what you said about each person: which results are theirs, and which changes are done. A later scan uses it.
- `output/undo/` holds the old values of a profile before a change.
- `output/audit.log.jsonl` records who started each scan, and why.
- The command `delete` deletes one scan, the scans of one person, or all scans of an age.

## Intended use

Eidolon is for scanning **yourself**, or targets you are **explicitly authorized** to assess (authorized security testing, your own footprint). It surfaces real secrets, including plaintext passwords from breach dumps. **Do not use it to profile or surveil people without their consent.** You are responsible for complying with the terms of the data sources you configure and with applicable law.

## License

[AGPL-3.0](LICENSE). If you run a modified version as a network service, you must offer users its source.
