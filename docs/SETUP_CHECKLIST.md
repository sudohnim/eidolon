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
| [`COURTLISTENER_API_TOKEN`](https://www.courtlistener.com) | Free account | Court records |
| [`OPENCORPORATES_API_KEY`](https://opencorporates.com/api_access) | Free or paid plan | Company records |
| [`HIBP_API_KEY`](https://haveibeenpwned.com/API/Key) | Paid subscription | Breaches and pastes with your email |
| [`DEHASHED_API_KEY`](https://dehashed.com) | Paid subscription | Your leaked passwords and records |
| [`WHOXY_API_KEY`](https://www.whoxy.com) | Paid credits | Domains that your email registered |

The other variables are in [`.env.example`](../.env.example), each with a comment.

Without a key, the scan still searches XposedOrNot, Hudson Rock (your own email or username), Holehe, Maigret (only with a username), GitHub, Gravatar, PGP keys, the public registers and Common Crawl.

## 3. Google account (optional)

GHunt shows what a Google account makes public.
It needs one login, in Docker:

```bash
./bin/ghunt-login.sh
```

## 4. Scan

Give your details one time.
Each later command uses them, and you can also change them in the file that it names:

```bash
uv run eidolon start
```

To leave the people-search sites, no scan is necessary: run `eidolon optout`.

Each scan needs `--authorized-by` and `--reason`.
Both go to the audit log on your computer.

```bash
uv run eidolon --email you@example.com --authorized-by "you" --reason "self"
```

A name needs a city, a state or a zip code.

```bash
uv run eidolon --name "Your Name" --state CA --authorized-by "you" --reason "self"
```

The scan ends with the three worst leaks.
`uv run eidolon report` has all of them.

Go through the leaks, one at a time:

```bash
uv run eidolon fix
```

## 5. MCP server

The [readme](../README.md#install) has the plugin and the configuration for each client.

```bash
uv run eidolon-mcp
```

## 6. A browser for the opt-outs (optional)

The skill `broker-optout` fills forms with a browser that your AI client can move.
The browser of the client works. After your OK, eidolon then gives the model the values that each form needs.
[Playwright MCP](https://github.com/microsoft/playwright-mcp) can take the values from a file on your computer.
The model types them by their names.

Write the file `~/.eidolon/me.env`, with only the values that the forms need:

```
MY_FIRST_NAME=Jane
MY_LAST_NAME=Doe
MY_EMAIL=jane@example.com
MY_CITY=Albany
MY_STATE=New York
```

Let only your user read it:

```bash
chmod 600 ~/.eidolon/me.env
```

Add the browser to the configuration of your client, with the full path of the file:

```json
{
  "mcpServers": {
    "playwright": {
      "command": "npx",
      "args": ["@playwright/mcp@0.0.88", "--secrets", "/Users/you/.eidolon/me.env"]
    }
  }
}
```

A client other than Claude Code has no hook, so put `eidolon-browser` in front of the browser:

```json
{
  "mcpServers": {
    "playwright": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/sudohnim/eidolon", "eidolon-browser", "npx", "@playwright/mcp@0.0.88", "--secrets", "/Users/you/.eidolon/me.env"]
    }
  }
}
```

It stops each step that types or clicks on a site before your OK for the batch, and each link of a page outside the batch.
It reads the page before each of these steps, and stops the step if the page or its form belongs to another site.
Give it the same `RESULTS_OUTPUT_PATH` as `eidolon-mcp`, if you set one: it reads your OKs there.
Remove the other browsers from this client, because it checks only its own.
If the client cannot show a question of the server, the server records no answer and no OK.
Then run `eidolon optout` in a terminal, and answer there. For the results that are no people-search page, run `eidolon fix`.

Then tell the agent the names in the file, not the values.
Keep the window visible, because some sites refuse a browser without one.

The names hide the values in most replies, but this is no protection against the model:

- A picture of the page shows each value.
- A page can show a value in another form, such as capitals. The model then sees it.
- The list of requests and the files of the tool can have the values.
- A list, such as the state, needs the value itself.

So let the agent take no picture of a full form, and read no list of requests.

## 7. A mailbox for the opt-outs (optional)

Many sites confirm a request with a link in an email.
Your AI client can open it, but do not connect your main mailbox: it has password resets and mail of your bank.
Make a second mailbox that gets only the mail of the sites.

1. Make a new Gmail account. Put nothing else in it.
2. In your main mailbox, open **Settings**, then **Forwarding and POP/IMAP**. Add the new address, and confirm it with the code that Gmail sends there. Do not turn on the forwarding of all mail.
3. Make the filters, and import them in **Settings**, **Filters and Blocked Addresses**, **Import filters**. They forward only the mail of the sites, and leave each message in your inbox. Do it again when a playbook gets a new sender.

   ```bash
   uv run eidolon mail-filter --to optouts@example.com > ~/Downloads/filters.xml
   ```

4. Connect only the new account to your AI client. The [guide of Google](https://developers.google.com/workspace/gmail/api/guides/configure-mcp-server) has the steps.
5. Use the address `https://gmailmcp.googleapis.com/mcp/v1self`. It can write a draft, but it cannot send, reply or forward.
6. In the settings of the connector, forbid the tools that delete or change: `trash_message`, `trash_thread`, `create_filter`, `mark_message_spam` and `mark_thread_spam`. If your client gives you no other address than `/mcp/v1`, also forbid `forward`, `reply` and `send_message`.

Still type your real address in the forms, because a site can use it to find your record.
Without this mailbox, you open the links yourself.

## 8. Tests

The tests use fixtures and send nothing.

```bash
uv run pytest -q
```
