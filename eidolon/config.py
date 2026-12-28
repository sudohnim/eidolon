"""The variables of the program, from the environment or from ``.env``."""

import os
import re
from dataclasses import dataclass
from pathlib import Path

from dotenv import dotenv_values

from eidolon import __version__

#: the files of a user who does not work in a clone, e.g. with Claude Desktop
HOME = Path.home() / ".eidolon"


def load_env_files() -> None:
    """Read ``.env`` from the working folder, the clone and the home folder.

    The first value of a variable wins. A relative output folder is relative to
    the ``.env`` that names it.
    """
    for folder in (Path.cwd(), Path(__file__).parents[1], HOME):
        for key, value in dotenv_values(folder / ".env").items():
            if not value:
                continue
            if key == "RESULTS_OUTPUT_PATH" and not value.startswith("#"):
                value = str(folder / Path(value).expanduser())
            os.environ.setdefault(key, value)


load_env_files()


@dataclass(frozen=True)
class Variable:
    """One variable of ``.env``. A key also says which source it opens."""

    default: str = ""
    opens: str = ""
    plan: str = ""
    url: str = ""


#: the paid plans come first, because the report shows the keys in this order
VARIABLES: dict[str, Variable] = {
    "HIBP_API_KEY": Variable(
        opens="Have I Been Pwned (breaches and pastes)",
        plan="Paid subscription",
        url="https://haveibeenpwned.com/API/Key",
    ),
    "HUDSONROCK_API_KEY": Variable(
        opens="Hudson Rock (stolen logins of the staff of a company)",
        plan="Paid subscription",
        url="https://www.hudsonrock.com",
    ),
    "DEHASHED_API_KEY": Variable(
        opens="DeHashed (leaked passwords)",
        plan="Paid subscription",
        url="https://dehashed.com",
    ),
    "WHOXY_API_KEY": Variable(
        opens="Whoxy (registered domains)",
        plan="Paid credits",
        url="https://www.whoxy.com",
    ),
    "SCRAPFLY_API_KEY": Variable(
        opens="Scrapfly (people-search broker sites)",
        plan="Free or paid plan",
        url="https://scrapfly.io",
    ),
    "APIFY_API_TOKEN": Variable(
        opens="Apify (data-broker lookup)",
        plan="Free or paid plan",
        url="https://apify.com",
    ),
    "APIFY_ACTOR_ID": Variable(
        opens="Apify (data-broker actor)",
        plan="Free or paid plan",
        url="https://apify.com",
    ),
    "SHODAN_API_KEY": Variable(
        opens="Shodan API (owner of each host)",
        plan="Free or paid plan",
        url="https://shodan.io",
    ),
    "NVD_API_KEY": Variable(
        opens="NVD (CVE lookup)",
        plan="Free key",
        url="https://nvd.nist.gov/developers/request-an-api-key",
    ),
    "FEC_API_KEY": Variable(
        opens="FEC (US election donations)",
        plan="Free key",
        url="https://api.data.gov/signup/",
    ),
    "GVM_PASSWORD": Variable(
        opens="OpenVAS (scan of the hosts in a scope file)",
        plan="Free software",
        url="https://greenbone.github.io/docs/latest/22.4/container/",
    ),
    "NUMVERIFY_API_KEY": Variable(
        opens="Numverify (live phone carrier)",
        plan="Free or paid plan",
        url="https://numverify.com",
    ),
    "OPENCORPORATES_API_KEY": Variable(
        opens="OpenCorporates (company records)",
        plan="Free or paid plan",
        url="https://opencorporates.com/api_access",
    ),
    "GITHUB_TOKEN": Variable(
        opens="GitHub (5,000 requests in an hour, not 60)",
        plan="Free token without any permission",
        url="https://github.com/settings/personal-access-tokens/new",
    ),
    "COURTLISTENER_API_TOKEN": Variable(
        opens="CourtListener (court records)",
        plan="Free account",
        url="https://www.courtlistener.com",
    ),
    # true: the author of the actor gets your Scrapfly key
    "APIFY_SEND_SCRAPFLY_KEY": Variable("false"),
    "GVM_SOCKET": Variable("/run/gvmd/gvmd.sock"),
    "GVM_USERNAME": Variable("admin"),
    # a command that gets the alerts of a company scan on stdin
    "EIDOLON_ALERT_COMMAND": Variable(),
    # each of these can end with the name of a source, e.g. EIDOLON_PROXY_HIBP
    "EIDOLON_PROXY": Variable(),
    "EIDOLON_REQUIRE_PROXY": Variable("false"),
    "EIDOLON_PACING": Variable(),  # seconds between two calls: "1.5,0.3"
    "EIDOLON_USER_AGENT": Variable(f"eidolon/{__version__}"),
    "RESULTS_OUTPUT_PATH": Variable(str(HOME / "output")),
    # the most popular sites; all of them take minutes
    "MAIGRET_TOP_SITES": Variable("500"),
    # the most that a scan waits for one source
    "PER_TOOL_TIMEOUT_S": Variable("120"),
    "TEST_MODE": Variable("false"),
}

SOURCE_KEYS = {name: v for name, v in VARIABLES.items() if v.opens}


def validate():
    """Non-fatal: tools skip cleanly when unconfigured. Warn only if NO data
    source is configured at all (a scan would have nothing to report)."""
    if not any(get(k) for k in SOURCE_KEYS):
        print(
            "WARNING: no data-source API keys configured - the scan will be "
            "sparse. See .env.example for what each key unlocks."
        )


def get(key: str, source: str = "") -> str:
    """A variable, or the one for ``source`` if it has its own."""
    own = f"{key}_{re.sub(r'[^A-Z0-9]', '_', source.upper())}"
    value = (os.getenv(own, "") if source else "") or os.getenv(key, "")
    # python-dotenv loads "KEY=   # note" as "# note"
    return VARIABLES[key].default if not value or value.startswith("#") else value


def is_on(key: str, source: str = "") -> bool:
    return get(key, source).lower() in ("1", "true", "yes", "on")


def is_test_mode() -> bool:
    return is_on("TEST_MODE")


def scrub(text: str) -> str:
    """Remove the key values and the URL queries from an error message."""
    for key in SOURCE_KEYS:
        if len(value := get(key)) > 5:
            text = text.replace(value, "***")
    return re.sub(r"(https?://[^\s?'\"]+)\?[^\s'\"]+", r"\1?***", text)
