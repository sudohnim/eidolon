"""GitHub - the account behind an email or username, and its commit emails.

Each public commit shows the author's email. GitHub links a commit to an
account only when its owner proved that the email is theirs. Free; a token gives
more requests.
"""

from collections import Counter

import httpx
import structlog
from pydantic import BaseModel

from eidolon import config
from eidolon.core.findings import Account, Confidence, Finding, Severity
from eidolon.sources._http import client
from eidolon.sources.base import SourceLocked, Tool

API = "https://api.github.com"
PAGE = 100


def _check_token(response: httpx.Response) -> None:
    if response.status_code == 401:
        raise SourceLocked({"GITHUB_TOKEN": "rejected"})


def github_client() -> httpx.Client:
    http = client()
    if token := config.get("GITHUB_TOKEN"):
        http.headers["Authorization"] = f"Bearer {token}"
        http.event_hooks = {"response": [_check_token]}
    return http


class GithubInput(BaseModel):
    email: str = ""
    username: str = ""


class GithubOutput(BaseModel):
    username: str = ""
    url: str = ""
    #: only the fields that the profile shows
    profile: dict[str, str] = {}
    emails: list[str] = []
    #: the account owns the email that the scan searched
    by_email: bool = False


class Github(Tool[GithubInput, GithubOutput]):
    name = "github"
    output_schema = GithubOutput
    timeout_s = 45
    vendor = "api.github.com"

    def to_findings(self, out: GithubOutput) -> list[Finding]:
        if not out.username:
            return []
        confidence = Confidence.CONFIRMED if out.by_email else Confidence.POSSIBLE
        selector = "" if out.by_email else out.username
        findings: list[Finding] = [
            Account(
                dedup_key="account:github",
                title="GitHub",
                severity=Severity.MEDIUM if out.emails else Severity.LOW,
                confidence=confidence,
                selector=selector,
                platform="GitHub",
                url=out.url,
                active=out.by_email,
                payload={
                    "profile": {
                        **out.profile,
                        "username": out.username,
                        "emails": ", ".join(out.emails),
                    }
                },
            )
        ]
        facts = [("EMAILADDR", e) for e in out.emails]
        if " " in (fullname := out.profile.get("fullname", "")):
            facts.append(("HUMAN_NAME", fullname))
        findings += [
            Finding(
                kind="footprint_element",
                dedup_key=f"github:{value}",
                title=value,
                confidence=confidence,
                selector=selector,
                payload={"element_type": kind, "value": value},
            )
            for kind, value in facts
        ]
        return findings

    def run_summary(self, out: GithubOutput) -> str:
        if not out.username:
            return "no account"
        return f"account {out.username}, {len(out.emails)} emails in its commits"

    def _run(self, inp: GithubInput, log: structlog.stdlib.BoundLogger) -> GithubOutput:
        with github_client() as http:

            def commits(query: str) -> dict:
                params: dict[str, str | int] = {
                    "q": query,
                    "sort": "author-date",
                    "per_page": PAGE,
                }
                resp = http.get(f"{API}/search/commits", params=params)
                if resp.status_code == 422:  # the account hides its activity
                    return {"items": [], "total_count": 0}
                resp.raise_for_status()
                body: dict = resp.json()
                return body

            owners: Counter[str] = Counter()
            if inp.email:
                owners.update(
                    c["author"]["login"]
                    for c in commits(f"author-email:{inp.email}")["items"]
                    if c.get("author")
                )
            username = owners.most_common(1)[0][0] if owners else inp.username
            if not username:
                log.info("ok", found=False)
                return GithubOutput()

            resp = http.get(f"{API}/users/{username}")
            if resp.status_code == 404 or resp.json().get("type") == "Organization":
                return GithubOutput()
            resp.raise_for_status()
            user = resp.json()
            found = commits(f"author:{username}")

        emails = Counter(
            c["commit"]["author"]["email"].lower()
            for c in found["items"]
            if (c.get("author") or {}).get("login") == user["login"]
        )
        if found["total_count"] > PAGE:
            self.incomplete = (
                f"read the newest {PAGE} of {found['total_count']} commits"
            )
        fields = {
            "fullname": user.get("name"),
            "company": user.get("company"),
            "location": user.get("location"),
            "bio": user.get("bio"),
            "website": user.get("blog"),
            "twitter": user.get("twitter_username"),
            "created_at": user.get("created_at"),
            "image": user.get("avatar_url"),
        }
        log.info("ok", found=True)
        return GithubOutput(
            username=user["login"],
            url=user["html_url"],
            profile={k: str(v) for k, v in fields.items() if v},
            emails=[
                e
                for e, _ in emails.most_common()
                if "@" in e and not e.endswith("noreply.github.com")
            ],
            by_email=bool(owners),
        )
