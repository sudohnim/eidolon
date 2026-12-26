"""Profiles from sites with a public API. Free, no key.

Many large sites refuse an automated look at the profile page but publish an
API for the same data, often with a real name or a country.
"""

from __future__ import annotations

from collections.abc import Callable
from contextvars import copy_context
from typing import Any, NamedTuple
from urllib.parse import quote

import httpx
import structlog

from eidolon.core.findings import Account, Confidence, Finding, Severity
from eidolon.sources._http import client
from eidolon.sources.base import Tool
from eidolon.sources.maigret import MaigretInput
from eidolon.sources.name_search import NamedAccount, NameSearchOutput, shown_fields
from eidolon.utils import daemon_future


class Site(NamedTuple):
    #: the platform name of Maigret, so that one account is one finding
    platform: str
    api: str
    page: str
    #: the profile fields, or None if the answer holds no such account
    read: Callable[[Any], dict[str, str] | None]


def _keybase(body: Any) -> dict[str, str] | None:
    # a name that Keybase does not allow gives no list
    user = (body.get("them") or [None])[0]
    p = (user or {}).get("profile") or {}
    return user and shown_fields(
        fullname=p.get("full_name"), location=p.get("location"), bio=p.get("bio")
    )


SITES = (
    Site(
        "Chess",
        "https://api.chess.com/pub/player/{}",
        "https://www.chess.com/member/{}",
        lambda b: shown_fields(
            fullname=b.get("name"),
            location=b.get("location"),
            country=b.get("country", "").rpartition("/")[2],
            image=b.get("avatar"),
        ),
    ),
    Site(
        "Lichess",
        "https://lichess.org/api/user/{}",
        "https://lichess.org/@/{}",
        lambda b: (
            None
            if b.get("disabled")
            else shown_fields(
                fullname=(p := b.get("profile") or {}).get("realName"),
                location=p.get("location"),
                country=p.get("flag"),
                bio=p.get("bio"),
                website=p.get("links"),
            )
        ),
    ),
    Site(
        "codeforces.com",
        "https://codeforces.com/api/user.info?handles={}",
        "https://codeforces.com/profile/{}",
        lambda b: shown_fields(
            fullname=" ".join(
                filter(None, map(b["result"][0].get, ("firstName", "lastName")))
            ),
            location=b["result"][0].get("city"),
            country=b["result"][0].get("country"),
            company=b["result"][0].get("organization"),
        ),
    ),
    Site(
        "WordPress",
        "https://public-api.wordpress.com/rest/v1.1/sites/{}.wordpress.com",
        "https://{}.wordpress.com",
        lambda b: shown_fields(
            bio=b["description"].replace("Just another WordPress.com weblog", "")
        ),
    ),
    Site(
        "Docker Hub",
        "https://hub.docker.com/v2/users/{}/",
        "https://hub.docker.com/u/{}",
        lambda b: shown_fields(
            fullname=b.get("full_name"),
            location=b.get("location"),
            company=b.get("company"),
            website=b.get("profile_url"),
            image=b.get("gravatar_url"),
            created_at=b.get("date_joined"),
        ),
    ),
    Site(
        "GitLab",
        "https://gitlab.com/api/v4/users?username={}",
        "https://gitlab.com/{}",
        lambda b: (
            shown_fields(
                fullname=b[0].get("name"),
                email=b[0].get("public_email"),
                image=b[0].get("avatar_url"),
            )
            if b
            else None
        ),
    ),
    Site(
        "Bluesky",
        "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile"
        "?actor={}.bsky.social",
        "https://bsky.app/profile/{}.bsky.social",
        lambda b: shown_fields(
            fullname=b.get("displayName"),
            bio=b.get("description"),
            image=b.get("avatar"),
            created_at=b.get("createdAt"),
        ),
    ),
    Site(
        "HuggingFace",
        "https://huggingface.co/api/users/{}/overview",
        "https://huggingface.co/{}",
        lambda b: shown_fields(
            fullname=b.get("fullname"),
            bio=b.get("details"),
            created_at=b.get("createdAt"),
        ),
    ),
    Site(
        "Scratch",
        "https://api.scratch.mit.edu/users/{}",
        "https://scratch.mit.edu/users/{}",
        lambda b: shown_fields(
            country=b["profile"].get("country"),
            bio=b["profile"].get("bio"),
            created_at=b["history"].get("joined"),
        ),
    ),
    Site(
        "Keybase",
        "https://keybase.io/_/api/1.0/user/lookup.json?usernames={}&fields=profile",
        "https://keybase.io/{}",
        _keybase,
    ),
    Site(
        "dev.to",
        "https://dev.to/api/users/by_username?url={}",
        "https://dev.to/{}",
        lambda b: shown_fields(
            fullname=b.get("name"),
            location=b.get("location"),
            bio=b.get("summary"),
            website=b.get("website_url"),
            github=b.get("github_username"),
            twitter=b.get("twitter_username"),
            image=b.get("profile_image"),
        ),
    ),
    Site(
        "codeberg.org",
        "https://codeberg.org/api/v1/users/{}",
        "https://codeberg.org/{}",
        lambda b: shown_fields(
            fullname=b.get("full_name"),
            location=b.get("location"),
            bio=b.get("description"),
            website=b.get("website"),
            created_at=b.get("created"),
        ),
    ),
    Site(
        "MixCloud",
        "https://api.mixcloud.com/{}/",
        "https://www.mixcloud.com/{}/",
        lambda b: shown_fields(
            fullname=b.get("name"),
            location=b.get("city"),
            country=b.get("country"),
            bio=b.get("biog"),
            created_at=b.get("created_time"),
        ),
    ),
)


def _look_up(site: Site, username: str) -> NamedAccount | None:
    with client(timeout=httpx.Timeout(10.0)) as http:
        resp = http.get(site.api.format(quote(username, safe="")))
    # Codeforces and Bluesky answer 400 for an unknown account
    if resp.status_code in (400, 404):
        return None
    resp.raise_for_status()
    profile = site.read(resp.json())
    if profile is None:
        return None
    return NamedAccount(
        platform=site.platform,
        url=site.page.format(quote(username, safe="")),
        profile=profile,
    )


class UsernameApis(Tool[MaigretInput, NameSearchOutput]):
    name = "username_apis"
    input_type = "name"
    input_schema = MaigretInput
    output_schema = NameSearchOutput
    timeout_s = 45
    #: one API per site
    vendor = ""

    def _input_value(self, inp: MaigretInput) -> str:
        return inp.username

    def to_findings(self, out: NameSearchOutput) -> list[Finding]:
        return [
            Account(
                dedup_key=f"account:{a.platform.lower()}",
                title=a.platform,
                severity=Severity.LOW,
                confidence=Confidence.UNVERIFIED,
                platform=a.platform,
                url=a.url,
                payload={"profile": a.profile} if a.profile else {},
            )
            for a in out.accounts
        ]

    def run_summary(self, out: NameSearchOutput) -> str:
        return f"{len(out.accounts)} profiles found with {len(SITES)} public APIs"

    def _run(
        self, inp: MaigretInput, log: structlog.stdlib.BoundLogger
    ) -> NameSearchOutput:
        futures = {
            site.platform: daemon_future(
                copy_context().run, _look_up, site, inp.username
            )
            for site in SITES
        }
        self._settle(futures.values())
        accounts, failed = [], []
        for platform, future in futures.items():
            try:
                if account := future.result(timeout=0):
                    accounts.append(account)
            except Exception as e:
                log.warning("site failed", site=platform, error=type(e).__name__)
                failed.append(platform)
        if len(failed) == len(SITES):
            raise RuntimeError("no site answered")
        if failed:
            self.incomplete = f"no answer from {', '.join(failed)}"
        log.info("ok", accounts=len(accounts))
        return NameSearchOutput(accounts=accounts)
