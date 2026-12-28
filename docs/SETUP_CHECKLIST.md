# Setup

Each key is optional.
A source without its key is skipped, and the report lists it with the key that it needs.

## 1. Install

Python 3.12 or later and [uv](https://docs.astral.sh/uv/) are necessary.

```bash
git clone https://github.com/sudohnim/eidolon && cd eidolon
uv sync
cp .env.example .env
```

`./bin/setup.sh` does the same, and also turns on the check before each commit and runs the tests.
With the plugin or `uvx`, no clone is necessary: put the keys in `~/.eidolon/.env`.

## 2. Keys

Start with the free ones.

| Key | Price | What it adds |
|---|---|---|
| [`GITHUB_TOKEN`](https://github.com/settings/personal-access-tokens/new) | Free, and no permission is necessary | 5,000 GitHub requests in an hour, not 60 |
| [`FEC_API_KEY`](https://api.data.gov/signup/) | Free | US election donations |
| [`COURTLISTENER_API_TOKEN`](https://www.courtlistener.com) | Free account | Court records |
| [`OPENCORPORATES_API_KEY`](https://opencorporates.com/api_access) | Free or paid plan | Company records |
| [`NUMVERIFY_API_KEY`](https://numverify.com) | Free or paid plan | The carrier of a phone number |
| [`APIFY_API_TOKEN` and `APIFY_ACTOR_ID`](https://apify.com) | Free or paid plan | Data brokers |
| [`SCRAPFLY_API_KEY`](https://scrapfly.io) | Free or paid plan | People-search sites |
| [`HIBP_API_KEY`](https://haveibeenpwned.com/API/Key) | Paid subscription | Breaches and pastes with your email |
| [`DEHASHED_API_KEY`](https://dehashed.com) | Paid subscription | Your leaked passwords and records |
| [`WHOXY_API_KEY`](https://www.whoxy.com) | Paid credits | Domains that your email registered |

The other variables are in [`.env.example`](../.env.example), each with a comment.

Without a key, the scan still searches XposedOrNot, Hudson Rock (your own email or username), Holehe, Maigret, GitHub, Gravatar, PGP keys, the public registers and Common Crawl.

## 3. Google account (optional)

GHunt shows what a Google account makes public.
It needs one login, in Docker:

```bash
./bin/ghunt-login.sh
```

## 4. Scan

Each scan needs `--authorized-by` and `--reason`.
Both go to the audit log on your computer.

```bash
uv run eidolon --email you@example.com --authorized-by "you" --reason "self"
```

A name needs a city, a state or a zip code.

```bash
uv run eidolon --name "Your Name" --state CA --authorized-by "you" --reason "self"
```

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
The browser of the client works, but the model then sees each value that it types.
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

Then tell the agent the names in the file, not the values.
Keep the window visible, because some sites refuse a browser without one.

The names hide the values in most replies, but this is no protection against the model:

- A picture of the page shows each value.
- A page can show a value in another form, such as capitals. The model then sees it.
- The list of requests and the files of the tool can have the values.
- A list, such as the state, needs the value itself.

So let the agent take no picture of a full form, and read no list of requests.

## 7. Tests

The tests use fixtures and send nothing.

```bash
TEST_MODE=true uv run pytest -q
```
