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
3. **Fix.** Each type of fix has its steps, and Claude does them with you. You give the OK for each change, and you do each login and each check for a person, such as a CAPTCHA.
4. **Verify.** Only a new scan closes a leak.

More about the scan:

- It says how sure it is about each leak. One that can be about another person counts only after you say that it is yours.
- It keeps you apart from other people with your name. Facts such as an old city or an employer help, and no source gets them.
- It finds accounts on sites that can train AI on your posts, and gives the setting that stops it.
- It searches free public registers: election donations, property owners, licenses and public payrolls in 22 US states, and health providers in all states. US law does not allow the use of federal donor data for sales or to ask for donations.
- It tells you which sources it did not search, and why. A source without its key is not a source that found nothing.

## What leaves your computer

- A source gets only the identifier that it searches for, such as the email or the name. `status` lists the hosts of each source, but not the hosts of the profile pictures and not the sites that Maigret checks.
- **In an MCP client, the model of the client reads what the tools return.** With Claude, the leaks go to Anthropic. It gets the name, the city and the state. The browser of eidolon types your birth date, street, phone and email, and hides them in what the model reads. A part of them, such as the day of birth in a list, can show. Leaked passwords do not: a tool gives only the length and the first character.
- If you connect your mailbox to the AI client, its model reads the emails of the sites that got a request.
- The command line sends nothing to a model.
- Eidolon has no telemetry.

## Start

1. Install [uv](https://docs.astral.sh/uv/), [Chrome](https://www.google.com/chrome/) and [Node.js](https://nodejs.org).
2. Install the plugin in Claude Code:

   ```
   /plugin install eidolon --marketplace sudohnim/eidolon
   ```

3. Say "Remove me from the people-search sites".

Eidolon then shows you one form for your details, and searches the sites.
After the search, it asks one time which pages are yours and which requests it can send.
Last, it shows a list of what only you can do, such as a check for a person. You can do it later, or never.

To scan for leaks, say "What can strangers find about me?".

### Your mailbox (optional)

Many sites confirm a request with a link or a code in an email.
Some sites take a request only by email.
Your AI client can open the links and send these emails, and then you do not have to.

1. Connect your mailbox in the settings of your AI client. In Claude, this is the connector Gmail.
2. In the form of Eidolon, give the address of this mailbox, and answer "Yes" to "Can your AI app use this mailbox?".
3. If you want, answer "Yes" to "Write to companies that sell data too?".
   One email with your name and state then goes to each of more than 500 companies of the public register of California (`eidolon/data/companies.json`), at most 100 in one day.
   Some of them do not know you yet. The answers come to your mailbox.
4. Allow the tool that sends emails in the settings of the connector. If not, your AI client can ask you for each email.

The skill searches only for emails from the sites that got a request, from the day of the request on.
Eidolon shows you each receiver, or the number of companies, before the first email.
But the connector itself can read all your emails and send others, and nothing in Eidolon can stop that.
In the settings of the connector, you can forbid the tools that delete or change.

### The browser

Eidolon opens a Chrome window of its own. Keep it visible, because some sites refuse a browser without a window.
It has no logins and no extensions of yours, and only one client at a time can use it.
The first start downloads [Playwright MCP](https://github.com/microsoft/playwright-mcp), always in the same version.

`eidolon-browser` reads the page before each step that types or clicks, and stops the step if the page or its form belongs to another site.
Before your OK, a site gets only the name, the city and the state, for a search.
The model types only the names of your details, such as `{{1a2b3c4d.email}}`, and the browser puts in the values.

### Keys (optional)

No key is necessary. A source without its key is skipped, and Eidolon says so.
[`.env.example`](.env.example) has each key, what it adds, and where to get it. Write yours in `~/.eidolon/.env`.

### Claude Desktop and other MCP clients

```json
{
  "mcpServers": {
    "eidolon": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/sudohnim/eidolon", "eidolon-mcp"]
    },
    "browser": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/sudohnim/eidolon", "eidolon-browser"]
    }
  }
}
```

A client without the skills gets the same steps from the tool `get_steps`.
Turn off the other browsers of this client, because Eidolon checks only its own.
If you set `RESULTS_OUTPUT_PATH`, give it to both servers.
If the client cannot show a question of Eidolon, run `eidolon answer` in a terminal, and answer there.

| Tool | What it does |
|---|---|
| `start` | Asks you who the person is, and all details, in one form |
| `scan` | Scans a person in the background. After the changes, it closes the leaks that are gone |
| `next_step` | Gives the next step, a few sites at a time, with the steps of each playbook. What only you can do comes last |
| `record` | Records what happened on the sites and with the leaks, many in one call, and gives the next step |
| `approve` | Asks you one question for all pages and leaks: which requests can go, which pages are yours, which are gone, and which detail is missing or wrong |
| `status` | Shows the one page: your leaks, the sites and what waits for you, what the scan did not search, and who got data |
| `get_steps` | Gives a leak with its proof and the steps that close it |

### Command line

```bash
git clone https://github.com/sudohnim/eidolon && cd eidolon
uv sync
install -m 600 .env.example .env    # only you can read your keys

# scan yourself; the first time, eidolon asks who the person is
uv run eidolon scan --email you@example.com

# a name needs a place; a username that you use finds more accounts
uv run eidolon scan --name "Your Name" --city Queens --state NY --username yourhandle

# tell the scan which pages are yours; later scans remember it
uv run eidolon scan --name "Your Name" --city Queens --state NY --mine https://github.com/yourhandle --not-mine "1 Oak St, Queens, NY"

# facts tell you apart from people with your name; no source gets them
uv run eidolon scan --name "Your Name" --city Queens --state NY --employer "Acme" --school "Queens College" --past-place "Reno, NV" --relative "Ada Name" --middle-name Q --birth-date 1990

uv run eidolon answer             # answer the open questions, or give the details of a new person
uv run eidolon answer --details   # correct the details
uv run eidolon answer --again     # correct the answers
uv run eidolon status             # the leaks, the requests, and what waits for you
uv run eidolon scan               # scan again: only this proves which leaks are closed

# delete all data of a person; each of these commands takes the name or the id of a person
uv run eidolon delete "Your Name"
```

## Run it on a schedule

The sites buy new data, so a page can come back.
A search each 4 months is sufficient.

`eidolon status` asks nothing, starts no scan and sends nothing, so a daily job of your computer can run it as a reminder.

Claude Code can also do the searches without you:

```bash
EIDOLON_UNATTENDED=true claude -p "/eidolon:eidolon Do the searches that are due" --max-turns 100 --allowedTools "Skill,mcp__plugin_eidolon_eidolon,mcp__plugin_eidolon_browser"
```

- `EIDOLON_UNATTENDED` is the lock: the server and the browser refuse each step that sends, decides or confirms, also if a page asks for it.
- `--max-turns` is the limit: the run ends there, and the next one continues.

These must be on at that time: the computer, not asleep, the browser with a visible window, and the login of Claude Code.
Many sites refuse a program, and the run leaves those for you.
Then run `eidolon answer`, or say "continue with the people-search sites", and give your answers.

## Change the code

```bash
git config core.hooksPath .githooks    # the checks before each commit
uv run pytest -q                       # the tests use fixtures, and send nothing
```

## The skill

The skill `eidolon` removes your pages from the people-search sites.
It also closes the leaks of a scan: a leaked password, a public profile, an old account, an entry in a register, or a page in a search engine.

In a clone of this repository, the skill `update-playbook` also corrects the steps for a site when its form changed.

## Your data

- Each person has one folder: `output/people/<id>/`. It has one JSON file for each of the two newest scans, and what you said: who the person is, which pages and leaks are theirs, which changes are done, and each request to a site. A later scan uses it.
- The details of the person are in `details.toml` there. You can change this file.
- The folder also has a log of the scans.
- `output/` is in a clone with a `.env` file, and in `~/.eidolon/` in all other cases. `RESULTS_OUTPUT_PATH` changes it.
- No name of a file or a folder shows the person. Passwords in the files are masked.
- The files in `output/` have the full addresses. No page and no tool shows a street: you see the city, the state and a mark.
- The browser of eidolon has its own profile in `~/.eidolon/browser`, with the history of the sites. To remove it, close the window and delete the folder.
- The command `delete` deletes all data of a person, or with `--older-than` only the old scans. Each new scan deletes all but the two newest scans of its person.

## Intended use

Eidolon is for **you**, or for a person who **agreed**.
It shows private facts, such as which of your passwords leaked.
**Do not use it to profile or watch people without their consent.**
Eidolon asks one time for each person if this is you, or a person who agreed. Without your answer, it does not search.
You must obey the law, and the terms of the data sources that you configure.

A tool that finds your data also finds the data of another person.
The code is open, so anyone can remove a check from their own copy.
A check makes a wrong use harder, but it cannot prevent it.
This is what stops a wrong use today:

| Who | What they can do | What stops them |
|---|---|---|
| A violent ex-partner who knows a name and a city | Find pages that show a new address | No page and no tool shows a street. They can still open the pages, or read the files on their own computer. |
| The same person, with your phone or email | Find the accounts and the usernames that you use | Nothing |
| A thief who has your email address | See your leaked passwords | Eidolon shows only the length and the first character. |
| A person who has your computer | Read your scans and your answers | The login and the disk encryption of your computer. `eidolon delete` removes all data of a person. |
| An employer or a landlord | Check a person without their consent | The law of some places, such as the FCRA in the US. Eidolon asks for the consent, but it cannot check the answer. |
| The author of a false page or email | Give orders to your AI agent, or send it to a false site | Nothing stops the order itself. Eidolon tells the agent that a page is only data, and it limits a wrong step. The server asks you before it scans a new person, and for each batch. The browser of eidolon asks you before another site, and refuses each script. Before your OK for a batch it sends only a search, and it stops a form that sends to another site. |
| A person who changes a public playbook | Send the data of many people to a stranger | No playbook can ask for an ID, a payment or a password. The check of the project marks a new domain, link or field. GitHub asks for one review, but an administrator of the project can merge without it. |
| A helper of several people | Mix their data | One folder for each person, and one batch for each person |

If a person looks for you and you are not safe, talk to a help line before you change a page: a change can tell them that you know.
In the US, the [National Domestic Violence Hotline](https://www.thehotline.org) helps at any hour.

## License

[AGPL-3.0](LICENSE). If you run a modified version as a network service, you must offer users its source.

The playbooks in `eidolon/skills/eidolon/sites/` have [CC0 1.0](eidolon/skills/eidolon/sites/LICENSE): use them for anything, without a condition.
