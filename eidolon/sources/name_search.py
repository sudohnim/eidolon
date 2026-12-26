"""Accounts that show the target's real name and place. Free, no key.

A username search only finds a handle that someone guessed. GitHub, Stack
Overflow and ORCID (researchers) let us search the name on the profile, and the
place filters it.
"""

from __future__ import annotations

import html
import re
from contextvars import copy_context

import structlog
from pydantic import BaseModel

from eidolon.core.findings import Account, Confidence, Finding, Severity
from eidolon.core.names import given_names, same_person
from eidolon.core.places import place_names, state_code
from eidolon.sources._http import client
from eidolon.sources.base import NotSearched, Tool
from eidolon.sources.github import API, github_client
from eidolon.sources.inputs import NameInput
from eidolon.utils import daemon_future

STACK = "https://api.stackexchange.com/2.3/users"
ORCID = "https://pub.orcid.org/v3.0"
#: GitHub allows 60 profile reads per hour without a token
MAX_PROFILES = 10
MAX_RESEARCHERS = 30


class NamedAccount(BaseModel):
    platform: str
    url: str
    #: only the fields that the profile shows
    profile: dict[str, str] = {}


class NameSearchOutput(BaseModel):
    accounts: list[NamedAccount] = []


def _is_near(location: str, inp: NameInput) -> bool:
    text = location.lower()
    if any(
        re.search(rf"\b{re.escape(p)}\b", text)
        for p in place_names(inp.city, inp.state)
    ):
        return True
    # "Reno, NV", but not the "in" of a sentence
    code = state_code(inp.state).upper()
    return bool(code and re.search(rf",\s*{code}\b", location))


def shown_fields(**values: object) -> dict[str, str]:
    return {k: html.unescape(str(v)) for k, v in values.items() if v}


def _github(inp: NameInput) -> tuple[list[NamedAccount], str]:
    found: list[NamedAccount] = []
    with github_client() as http:

        def get(path: str, **params: str | int) -> dict:
            resp = http.get(API + path, params=params)
            resp.raise_for_status()
            body: dict = resp.json()
            return body

        logins: dict[str, None] = {}
        for place in place_names(inp.city, inp.state):
            query = f'fullname:"{inp.name}" location:"{place}" type:user'
            hits = get("/search/users", q=query, per_page=MAX_PROFILES + 1)
            logins |= dict.fromkeys(u["login"] for u in hits["items"])
        for login in list(logins)[:MAX_PROFILES]:
            u = get(f"/users/{login}")
            if same_person(inp.name, u.get("name") or "") and _is_near(
                u.get("location") or "", inp
            ):
                profile = shown_fields(
                    username=login,
                    fullname=u.get("name"),
                    location=u.get("location"),
                    company=u.get("company"),
                    bio=u.get("bio"),
                    website=u.get("blog"),
                    image=u.get("avatar_url"),
                    created_at=u.get("created_at"),
                )
                found.append(
                    NamedAccount(platform="GitHub", url=u["html_url"], profile=profile)
                )
    cut = len(logins) > MAX_PROFILES
    return found, f"GitHub: read {MAX_PROFILES} profiles only" if cut else ""


def _stack(inp: NameInput) -> tuple[list[NamedAccount], str]:
    params: dict[str, str | int] = {
        "inname": inp.name,
        "site": "stackoverflow",
        "pagesize": 100,
    }
    with client() as http:
        resp = http.get(STACK, params=params)
    resp.raise_for_status()
    body = resp.json()
    found = [
        NamedAccount(
            platform="Stack Overflow",
            url=u["link"],
            profile=shown_fields(
                fullname=u["display_name"],
                location=u.get("location"),
                website=u.get("website_url"),
                image=u.get("profile_image"),
            ),
        )
        for u in body["items"]
        if same_person(inp.name, html.unescape(u["display_name"]))
        and _is_near(html.unescape(u.get("location") or ""), inp)
    ]
    more = "Stack Overflow: read the first 100 users" if body.get("has_more") else ""
    return found, more


def _orcid(inp: NameInput) -> tuple[list[NamedAccount], str]:
    first, *_, last = re.sub(r'["\\]', "", inp.name).split()
    given = " OR ".join(f'"{name}"' for name in given_names(first))
    query = f'given-names:({given}) AND family-name:"{last}"'
    found = []
    with client() as http:
        http.headers["Accept"] = "application/json"

        def get(path: str, **params: str | int) -> dict:
            resp = http.get(ORCID + path, params=params)
            resp.raise_for_status()
            body: dict = resp.json()
            return body

        hits = get("/expanded-search/", q=query, rows=200)
        people = [
            (hit["orcid-id"], name)
            for hit in hits["expanded-result"] or []
            if hit["institution-name"]
            and same_person(
                inp.name,
                name := f"{hit['given-names'] or ''} {hit['family-names'] or ''}",
            )
        ]
        for orcid_id, name in people[:MAX_RESEARCHERS]:
            history = get(f"/{orcid_id}/activities")
            places: dict[str, None] = {}
            shown: dict[str, dict[str, None]] = {}
            for part, one in (
                ("employments", "employment"),
                ("educations", "education"),
            ):
                for group in history[part]["affiliation-group"]:
                    entry = group["summaries"][0][f"{one}-summary"]
                    where = entry["organization"]["address"]
                    places[
                        f"{where['city']}, {where['region'] or where['country']}"
                    ] = None
                    title = entry["role-title"]
                    text = entry["organization"]["name"]
                    shown.setdefault(one, {})[
                        f"{text} ({title})" if title else text
                    ] = None
            near = [p for p in places if _is_near(p, inp)]
            if near:
                profile = shown_fields(
                    fullname=name,
                    location=near[0],
                    company="; ".join(shown.get("employment", {})),
                    school="; ".join(shown.get("education", {})),
                )
                url = f"https://orcid.org/{orcid_id}"
                found.append(NamedAccount(platform="ORCID", url=url, profile=profile))
    total = max(hits["num-found"] - 200, 0) + len(people)
    cut = f"ORCID: read {MAX_RESEARCHERS} of {total} researchers"
    return found, cut if total > MAX_RESEARCHERS else ""


class NameSearch(Tool[NameInput, NameSearchOutput]):
    name = "name_search"
    output_schema = NameSearchOutput
    timeout_s = 45
    #: one API per site
    vendor = ""

    def to_findings(self, out: NameSearchOutput) -> list[Finding]:
        return [
            Account(
                # two people with one name can both have an account
                dedup_key=f"account:{a.url.lower()}",
                title=a.platform,
                severity=Severity.LOW,
                confidence=Confidence.POSSIBLE,
                platform=a.platform,
                url=a.url,
                payload={"profile": a.profile},
            )
            for a in out.accounts
        ]

    def check(self, inp: NameInput) -> None:
        inp.need_full_name()
        if not (inp.city or inp.state):
            raise NotSearched("it needs a city or a state")

    def run_summary(self, out: NameSearchOutput) -> str:
        return f"{len(out.accounts)} accounts show this name and place"

    def _run(
        self, inp: NameInput, log: structlog.stdlib.BoundLogger
    ) -> NameSearchOutput:
        sites = {"GitHub": _github, "Stack Overflow": _stack, "ORCID": _orcid}
        futures = {
            site: daemon_future(copy_context().run, search, inp)
            for site, search in sites.items()
        }
        self._settle(futures.values())
        accounts: list[NamedAccount] = []
        notes, failed = [], 0
        for site, future in futures.items():
            try:
                found, note = future.result(timeout=0)
            except Exception as e:
                log.warning("site failed", site=site, error=type(e).__name__)
                found, note, failed = [], f"{site} failed", failed + 1
            accounts += found
            notes.append(note)
        if failed == len(sites):
            raise RuntimeError("no site answered")
        self.incomplete = "; ".join(filter(None, notes))
        log.info("ok", accounts=len(accounts))
        return NameSearchOutput(accounts=accounts)
