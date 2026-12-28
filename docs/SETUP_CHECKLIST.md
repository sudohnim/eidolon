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
| [`NVD_API_KEY`](https://nvd.nist.gov/developers/request-an-api-key) | Free | A faster search for known vulnerabilities |
| [`COURTLISTENER_API_TOKEN`](https://www.courtlistener.com) | Free account | Court records |
| [`OPENCORPORATES_API_KEY`](https://opencorporates.com/api_access) | Free or paid plan | Company records |
| [`NUMVERIFY_API_KEY`](https://numverify.com) | Free or paid plan | The carrier of a phone number |
| [`SHODAN_API_KEY`](https://shodan.io) | Free or paid plan | The owner of each host |
| [`APIFY_API_TOKEN` and `APIFY_ACTOR_ID`](https://apify.com) | Free or paid plan | Data brokers |
| [`SCRAPFLY_API_KEY`](https://scrapfly.io) | Free or paid plan | People-search sites |
| [`HIBP_API_KEY`](https://haveibeenpwned.com/API/Key) | Paid subscription | Breaches and pastes with your email |
| [`DEHASHED_API_KEY`](https://dehashed.com) | Paid subscription | Your leaked passwords and records |
| [`WHOXY_API_KEY`](https://www.whoxy.com) | Paid credits | Domains that your email registered |
| [`HUDSONROCK_API_KEY`](https://www.hudsonrock.com) | Paid subscription | Stolen logins of the staff of a company |

[OpenVAS](https://greenbone.github.io/docs/latest/22.4/container/) is free software for a scan of your own hosts.
It uses `GVM_PASSWORD`.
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

## 6. Tests

The tests use fixtures and send nothing.

```bash
TEST_MODE=true uv run pytest -q
```
