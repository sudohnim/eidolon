import secrets
from typing import Any

import httpx
import structlog
import trio
from pydantic import BaseModel

from eidolon.core.findings import Account, Confidence, Finding, Severity
from eidolon.sources.base import Tool

#: names that a capital first letter does not correct
_NAMES = {
    "aboutme": "About.me",
    "anydo": "Any.do",
    "blablacar": "BlaBlaCar",
    "buymeacoffee": "BuyMeACoffee",
    "cracked_to": "Cracked.to",
    "devrant": "devRant",
    "ebay": "eBay",
    "github": "GitHub",
    "hubspot": "HubSpot",
    "lastfm": "Last.fm",
    "lastpass": "LastPass",
    "mail_ru": "Mail.ru",
    "myspace": "MySpace",
    "office365": "Office 365",
    "protonmail": "Proton Mail",
    "soundcloud": "SoundCloud",
    "teamtreehouse": "Treehouse",
    "wordpress": "WordPress",
    "xnxx": "XNXX",
    "xvideos": "XVideos",
}


#: one dead forum must not hold the scan; the others answer within 5 seconds
MAX_SECONDS = 10


class HoleheInput(BaseModel):
    email: str


class HoleheMatch(BaseModel):
    platform: str
    exists: bool
    email_recovery: str | None = None
    phone_number: str | None = None
    rate_limited: bool = False
    #: the site clearly does not know a random address
    proven: bool = True


class HoleheOutput(BaseModel):
    email: str = ""
    platforms_checked: int = 0
    platforms_found: list[HoleheMatch] = []
    found_count: int = 0


class Holehe(Tool[HoleheInput, HoleheOutput]):
    name = "holehe"
    input_schema = HoleheInput
    output_schema = HoleheOutput
    #: no single vendor — probes ~121 platforms' password-reset flows
    vendor = ""

    def _input_value(self, inp: HoleheInput) -> str:
        return inp.email

    def to_findings(self, out: HoleheOutput) -> list[Finding]:
        """One Account per confirmed registration (password-reset probing is
        confirmation the address is registered, so active=True)."""
        return [
            Account(
                dedup_key=f"account:{name.lower()}",
                title=name,
                severity=Severity.MEDIUM,
                confidence=(Confidence.CONFIRMED if m.proven else Confidence.PROBABLE),
                platform=name,
                active=True,
            )
            for m in out.platforms_found
            if m.platform and m.exists
            for name in [_NAMES.get(m.platform, m.platform.capitalize())]
        ]

    def run_summary(self, out: HoleheOutput) -> str:
        return f"{out.found_count} registrations found"

    def _run(self, inp: HoleheInput, log: structlog.stdlib.BoundLogger) -> HoleheOutput:
        results, failed = trio.run(_run_async, inp.email)
        matches = [
            HoleheMatch(
                platform=r["name"],
                exists=r.get("exists", False),
                email_recovery=r.get("emailrecovery"),
                phone_number=r.get("phoneNumber"),
                rate_limited=r.get("rateLimit", False),
                proven=r.get("proven", True),
            )
            for r in results
        ]
        found = [m for m in matches if m.exists]
        silent = failed + sum(m.rate_limited for m in matches)
        if silent:
            self.incomplete = f"{silent} platforms blocked or failed the check"
        log.info("ok", checked=len(matches), found=len(found))
        return HoleheOutput(
            email=inp.email,
            platforms_checked=len(matches),
            platforms_found=found,
            found_count=len(found),
        )


async def _run_async(email: str) -> tuple[list[dict], int]:
    import holehe.modules
    from holehe.core import get_functions, import_submodules

    modules = import_submodules(holehe.modules)
    functions = get_functions(modules)

    # OPSEC.3: build the client through the shared egress-aware helper so the
    # active policy (proxy, UA, timeouts, trust_env=False) applies to every one
    # of the ~121 platform probes instead of a bare client.
    from eidolon.sources._http import async_client

    # a site that also knows a random address says yes to everything
    nobody = f"zq{secrets.token_hex(8)}@{email.rpartition('@')[2]}"
    out: list[dict] = []

    async def check(func: Any) -> None:
        answer = await _check_one(func, email, client)
        if answer and answer.get("exists"):
            control = await _check_one(func, nobody, client)
            if control and control.get("exists"):
                return
            answer["proven"] = bool(control and not control.get("rateLimit"))
        if answer:
            out.append(answer)

    async with async_client() as client:
        async with trio.open_nursery() as nursery:
            for func in functions:
                nursery.start_soon(check, func)

    return out, len(functions) - len(out)


async def _check_one(func: Any, email: str, client: httpx.AsyncClient) -> dict | None:
    """The answer of one site, or None when it fails or is too slow."""
    out: list[dict] = []
    with trio.move_on_after(MAX_SECONDS):
        try:
            await func(email, client, out)
        except Exception:
            pass
    return out[0] if out else None
