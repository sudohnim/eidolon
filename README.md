<p align="center">
  <img src="assets/logo.png" alt="Eidolon" width="160">
</p>

<!-- mcp-name: io.github.sudohnim/eidolon -->

# Eidolon

Eidolon is a privacy-first approach to finding and understanding your digital footprint. The stack uses OSINT tools to gather information based on your search parameters, then compiles it into a report. A **local** LLM suggests follow-up searches. The LLM runs on your machine and the results stay there. Each source gets only the identifier that it looks up, such as the email or the name, and the report lists the hosts that were contacted.

## What it does

- Aggregates ~25 OSINT sources — breaches, leaked credentials, data brokers, account enumeration, public records, phone/email intel, exposed hosts — into a single risk report.
- Maps findings to **MITRE ATT&CK** so you see what an attacker could actually do with what's exposed.
- Searches free public registers by name and place: election donations, property owners, licenses and public payrolls in 22 US states, and health providers in all of them. US law does not allow the use of federal donor data for sales or to ask for donations.
- Searches GitHub, Stack Overflow and ORCID for accounts that show the name and the place of the person.
- Searches the filings of the SEC for companies that name the person as officer, director or large owner.
- Searches a US phone number in 11 public license registers and in the FCC complaints about unwanted calls.
- Rates each result as confirmed, probable, possible or unverified. Unverified results never change the risk score.
- Flags **AI-training exposure** (which platforms may train on your data, and how to opt out).
- Risk scoring and the leaked-credential dossier are **deterministic** — built from scan state, not the LLM — so the report survives an LLM hiccup. The model suggests follow-up searches. With `AI_SUMMARY=true` it also writes the summary, but a small model can state wrong facts.
- Finds the paths from what a stranger knows to what you hide, plans the easiest changes that break them, and scans again to prove it. You approve each change.
- Outputs Markdown, PDF, and JSON.

## MCP-native

Eidolon runs as an [MCP](https://modelcontextprotocol.io) server, so you can drive it from any MCP client (Claude Desktop, Claude Code) — scan a target, list past scans, and read reports conversationally. It runs locally over stdio, and the results stay on your machine unless your MCP client sends them to its own model.

Tools: `scan_target`, `scan_scope`, `scan_company`, `scan_status`, `list_scans`, `get_report`, `get_plan`, `update_plan`, `verify_plan`, `reveal_credentials`. A scan takes minutes, so `scan_target` returns a `scan_id` immediately and runs in the background — poll `scan_status(scan_id)` until it reports `done`, then `get_report(scan_id)`. The leaked-credential dossier (plaintext passwords from breach dumps) is **redacted by default** and only returned when you explicitly call `reveal_credentials`.

## Requirements

Everything below is **optional** — Eidolon runs with whatever you give it and tells you, per source, what it couldn't check (no token) versus what it checked and found nothing.

- Python 3.12+ and [uv](https://docs.astral.sh/uv/) (required)
- [Ollama](https://ollama.com) for the local LLM: `ollama pull llama3.1:8b` - if it's down, the report is still produced deterministically.
- API keys - see [`.env.example`](.env.example). Each unlocks one data source and **skips cleanly** if absent or rejected (the report opens with a list of every skipped source and the plan or key it needs). A scan with no keys is sparse but still runs.

**New here? Start with the [Setup & Configuration guide](docs/SETUP_CHECKLIST.md)** — which keys to get, what each one costs, and what it unlocks.

## Quickstart

```bash
git clone https://github.com/sudohnim/eidolon && cd eidolon
uv sync
cp .env.example .env        # fill in your keys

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

# close the leaks: how does a stranger get from your username to your address?
uv run eidolon --name "Your Name" --state NY --username yourhandle --from yourhandle --hide address --authorized-by "you" --reason "self"
uv run eidolon fix            # go through the easiest changes, one at a time
uv run eidolon verify         # scan again, and show which paths are closed
uv run eidolon verify --due   # for a daily job: scan only when a change is due

# or run the MCP server (stdio)
uv run eidolon-mcp
```

### Use from Claude Desktop

**Option 1 — from a local clone** (loads `.env` from `cwd`):

```json
{
  "mcpServers": {
    "eidolon": {
      "command": "uv",
      "args": ["run", "eidolon-mcp"],
      "cwd": "/absolute/path/to/eidolon"
    }
  }
}
```

**Option 2 — from PyPI via `uvx`** (recommended, no clone needed). Pass your keys in the `env` block:

```json
{
  "mcpServers": {
    "eidolon": {
      "command": "uvx",
      "args": ["--from", "eidolon-osint", "eidolon-mcp"],
      "env": {
        "HIBP_API_KEY": "...",
        "DEHASHED_API_KEY": "...",
        "OLLAMA_HOST": "http://localhost:11434"
      }
    }
  }
}
```

**Option 3 — straight from GitHub** (pre-release / latest commit):

```json
{
  "mcpServers": {
    "eidolon": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/sudohnim/eidolon", "eidolon-mcp"],
      "env": {
        "HIBP_API_KEY": "...",
        "DEHASHED_API_KEY": "...",
        "OLLAMA_HOST": "http://localhost:11434"
      }
    }
  }
}
```

Add only the keys you have — the rest skip cleanly. Then ask Claude to "scan my email"; it calls `scan_target`, polls `scan_status`, and reads the report.

## How it works

A LangGraph pipeline: `intake → scan → matching → MITRE mapping → analysis → monitoring → closing → report`. Each source starts as soon as its input is ready. Both the CLI and the MCP server call the same `run_scan()` core; reads go through a small repository layer. See [`docs/ROADMAP.md`](docs/ROADMAP.md) for the architecture and where it's headed (stateful history, continuous monitoring).

## Intended use

Eidolon is for scanning **yourself**, or targets you are **explicitly authorized** to assess (authorized security testing, your own footprint). It surfaces real secrets, including plaintext passwords from breach dumps. **Do not use it to profile or surveil people without their consent.** You are responsible for complying with the terms of the data sources you configure and with applicable law.

## License

[AGPL-3.0](LICENSE). If you run a modified version as a network service, you must offer users its source.
