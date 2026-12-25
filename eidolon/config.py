import os
import re

from dotenv import load_dotenv

load_dotenv()

# Nothing is hard-required. Every data-source tool self-gates via its `requires`
# list and is reported as "skipped — no token" when its key is absent, so a scan
# runs with whatever the user has configured.
REQUIRED_VARS: list[str] = []

# env var -> (what it unlocks, plan it needs, where to get it); paid plans first
SOURCE_KEYS: dict[str, tuple[str, str, str]] = {
    "HIBP_API_KEY": (
        "Have I Been Pwned (breaches and pastes)",
        "Paid subscription",
        "https://haveibeenpwned.com/API/Key",
    ),
    "HUDSONROCK_API_KEY": (
        "Hudson Rock (stolen logins of the staff of a company)",
        "Paid subscription",
        "https://www.hudsonrock.com",
    ),
    "DEHASHED_API_KEY": (
        "DeHashed (leaked passwords)",
        "Paid subscription",
        "https://dehashed.com",
    ),
    "WHOXY_API_KEY": (
        "Whoxy (registered domains)",
        "Paid credits",
        "https://www.whoxy.com",
    ),
    "SCRAPFLY_API_KEY": (
        "Scrapfly (people-search broker sites)",
        "Free or paid plan",
        "https://scrapfly.io",
    ),
    "APIFY_API_TOKEN": (
        "Apify (data-broker lookup)",
        "Free or paid plan",
        "https://apify.com",
    ),
    "APIFY_ACTOR_ID": (
        "Apify (data-broker actor)",
        "Free or paid plan",
        "https://apify.com",
    ),
    "SHODAN_API_KEY": (
        "Shodan API (owner of each host)",
        "Free or paid plan",
        "https://shodan.io",
    ),
    "NVD_API_KEY": (
        "NVD (CVE lookup)",
        "Free key",
        "https://nvd.nist.gov/developers/request-an-api-key",
    ),
    "FEC_API_KEY": (
        "FEC (US election donations)",
        "Free key",
        "https://api.data.gov/signup/",
    ),
    "GVM_PASSWORD": (
        "OpenVAS (scan of the hosts in a scope file)",
        "Free software",
        "https://greenbone.github.io/docs/latest/22.4/container/",
    ),
    "NUMVERIFY_API_KEY": (
        "Numverify (live phone carrier)",
        "Free or paid plan",
        "https://numverify.com",
    ),
    "OPENCORPORATES_API_KEY": (
        "OpenCorporates (company records)",
        "Free or paid plan",
        "https://opencorporates.com/api_access",
    ),
    "COURTLISTENER_API_TOKEN": (
        "CourtListener (court records)",
        "Free account",
        "https://www.courtlistener.com",
    ),
}

OPTIONAL_VARS_WITH_DEFAULTS = {
    "TEST_MODE": "false",
    "RESULTS_OUTPUT_PATH": "output/",
    "OLLAMA_HOST": "http://localhost:11434",  # local LLM; narrative skipped if down
    "OLLAMA_MODEL": "llama3.1:8b",
    "AI_SUMMARY": "false",  # small models state wrong facts
    "OLLAMA_TIMEOUT": "180",  # seconds for the summary
    "MAIGRET_TOP_SITES": "500",  # most popular sites; all 3000+ take minutes
    "PER_TOOL_TIMEOUT_S": "120",  # the most that a scan waits for one source
    "HIBP_API_KEY": "",  # haveibeenpwned.com/API/Key (paid)
    "HUDSONROCK_API_KEY": "",  # hudsonrock.com - staff logins that malware stole
    "APIFY_API_TOKEN": "",  # apify.com — broker scanning
    "APIFY_SEND_SCRAPFLY_KEY": "false",  # true: the actor's author gets your key
    "APIFY_ACTOR_ID": "",  # the Apify actor used for broker lookups
    "SCRAPFLY_API_KEY": "",  # scrapfly.io — people-search scraping backend
    "SHODAN_API_KEY": "",  # shodan.io — exposed-host intel
    "FEC_API_KEY": "",  # optional; without it, a shared key with a low limit
    "NVD_API_KEY": "",  # optional; makes the CVE lookup 10 times faster
    "GVM_SOCKET": "/run/gvmd/gvmd.sock",  # the OpenVAS manager
    "GVM_USERNAME": "admin",
    "GVM_PASSWORD": "",
    "NUMVERIFY_API_KEY": "",  # free tier: 100 req/month at numverify.com
    "COURTLISTENER_API_TOKEN": "",  # free; courtlistener.com -> profile -> API
    "OPENCORPORATES_API_KEY": "",  # free tier at opencorporates.com/api_access
    "DEHASHED_EMAIL": "",  # account email for HTTP Basic auth at dehashed.com
    "DEHASHED_API_KEY": "",  # API key from dehashed.com profile (~$5/month)
    "EIDOLON_ALERT_COMMAND": "",  # gets the alerts of a company scan on stdin
    "WHOXY_API_KEY": "",  # whoxy.com — reverse WHOIS by email/name/company
}


def validate():
    """Non-fatal: tools skip cleanly when unconfigured. Warn only if NO data
    source is configured at all (a scan would have nothing to report)."""
    if not any(get(k) for k in SOURCE_KEYS):
        print(
            "WARNING: no data-source API keys configured — the scan will be "
            "sparse. See .env.example for what each key unlocks."
        )


def get(key: str) -> str:
    val = os.getenv(key, OPTIONAL_VARS_WITH_DEFAULTS.get(key))
    if val is None:
        raise RuntimeError(f"Env var {key} not set and has no default")
    # python-dotenv loads "KEY=   # note" as "# note"
    return "" if val.startswith("#") else val


def is_test_mode() -> bool:
    return get("TEST_MODE").lower() == "true"


def scrub(text: str) -> str:
    """Remove the key values and the URL queries from an error message."""
    for key in SOURCE_KEYS:
        if len(value := get(key)) > 5:
            text = text.replace(value, "***")
    return re.sub(r"(https?://[^\s?'\"]+)\?[^\s'\"]+", r"\1?***", text)
