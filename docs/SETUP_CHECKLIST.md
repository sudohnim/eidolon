# Setup

Each key is optional.
A source without its key is skipped, and the report lists it with the key that it needs.

## 1. Install

Python 3.12 or later and [uv](https://docs.astral.sh/uv/) are necessary.

```bash
git clone https://github.com/sudohnim/eidolon && cd eidolon
uv sync
install -m 600 .env.example .env    # only you can read your keys
```

To change the code, turn on the check before each commit: `git config core.hooksPath .githooks`.
With the plugin or `uvx`, no clone is necessary: put the keys in `~/.eidolon/.env`.

## 2. Keys

Start with the free ones.

| Key | Price | What it adds |
|---|---|---|
| [`GITHUB_TOKEN`](https://github.com/settings/personal-access-tokens/new) | Free, and no permission is necessary | 5,000 GitHub requests in an hour, not 60 |
| [`FEC_API_KEY`](https://api.data.gov/signup/) | Free | US election donations |
| [`HIBP_API_KEY`](https://haveibeenpwned.com/API/Key) | Paid subscription | Breaches and pastes with your email |
| [`DEHASHED_API_KEY`](https://dehashed.com) | Paid subscription | Which of your passwords leaked |
| [`WHOXY_API_KEY`](https://www.whoxy.com) | Paid credits | Domains that your email registered |

The other variables are in [`.env.example`](../.env.example), each with a comment.

Without a key, the scan still searches XposedOrNot, Hudson Rock (your own email or username), Holehe, Maigret (only a username that you give), GitHub, Gravatar, PGP keys, the public registers and Common Crawl.

## 3. Scan

Give your details one time.
Each later command uses them, and you can also change them in the file that it names:

```bash
uv run eidolon answer "Your Name, Albany, NY"
```

To leave the people-search sites, no scan is necessary: say it to your AI client.

Eidolon works only for you, or for a person who agreed.
It asks you this one time for each person, and keeps the answer in the folder of the person.

```bash
uv run eidolon scan --email you@example.com
```

A name needs a city, a state or a zip code.

```bash
uv run eidolon scan --name "Your Name" --state CA
```

The scan ends with the three worst leaks.
`uv run eidolon status` has all of them.

Say which results are yours, and which requests can go out:

```bash
uv run eidolon answer
```

## 4. MCP server

The [readme](../README.md#install) has the plugin and the configuration for each client.

```bash
uv run eidolon-mcp
```

## 5. The browser for the people-search sites

The skill `broker-optout` fills forms in a Chrome window of its own.
The program `eidolon-browser` opens it, and checks each step before it starts.

1. Install [Chrome](https://www.google.com/chrome/) and [Node.js](https://nodejs.org).
2. With the plugin, do nothing more. In another client, copy the JSON block with the two servers from the [readme](../README.md).

The first start downloads [Playwright MCP](https://github.com/microsoft/playwright-mcp), always in the same version.
The window has its own profile in `~/.eidolon/browser`, without your logins and your extensions.
This folder has the history of the sites. Close the window, and you can delete the folder.
Only one client at a time can use it.

`eidolon-browser` stops each step that types or clicks on a site before your OK for the batch, and each link of a page outside the batch.
It reads the page before each of these steps, and stops the step if the page or its form belongs to another site.
The model types only the names of your details, such as `{{1a2b3c4d.email}}`, and the lock puts in the values.
Before your OK, a site gets only the name, the city and the state, for a search.
In each answer, the lock hides your birth date, street, phone and email.
It does not hide the parts of a birth date in separate fields, such as the day.
Give it the same `RESULTS_OUTPUT_PATH` as `eidolon-mcp`, if you set one: it reads your OKs there.
Turn off the other browsers of this client, because it checks only its own.
If the client cannot show a question of the server, the server records no answer and no OK.
Then run `eidolon answer` in a terminal, and answer there.

Keep the window visible, because some sites refuse a browser without one.

## 6. Your mailbox for the answers of the sites (optional)

Many sites confirm a request with a link or a code in an email.
Your AI client can open it, and then you do not have to.

1. Connect your mailbox in the settings of your AI client. In Claude, this is the connector Gmail.
2. In the form of Eidolon, give the address of this mailbox, and answer "Yes" to "Can your AI app read this mailbox?".

The skill searches only for emails from the sites that got a request, from the day of the request on.
It opens only links to these sites.
But the connector itself can read all your emails, and nothing in Eidolon can stop that.
In the settings of the connector, you can forbid the tools that send, delete or change.

Without a connector, you open the links yourself. Eidolon shows a list of them.

## 7. Tests

The tests use fixtures and send nothing.

```bash
uv run pytest -q
```
