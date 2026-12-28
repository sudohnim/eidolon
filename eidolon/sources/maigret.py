import asyncio
import logging
import re
import secrets
import ssl
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

import structlog
from pydantic import BaseModel

from eidolon import config
from eidolon.core.egress import get_active_policy
from eidolon.core.findings import Account, Confidence, Finding, Severity
from eidolon.sources.base import Tool
from eidolon.sources.inputs import UsernameInput


class MaigretProfile(BaseModel):
    platform: str
    url: str
    status: str = "CLAIMED"
    #: what the profile page shows, e.g. fullname, location, linked accounts
    profile: dict[str, str] = {}
    links: list[str] = []


class MaigretOutput(BaseModel):
    username: str = ""
    platforms_checked: int = 0
    profiles_found: list[MaigretProfile] = []
    found_count: int = 0


class Maigret(Tool[UsernameInput, MaigretOutput]):
    name = "maigret"
    output_schema = MaigretOutput
    #: checks 3155 sites for a username - no single vendor host
    vendor = ""

    def to_findings(self, out: MaigretOutput) -> list[Finding]:
        """One Account per claimed profile. A username claim is NOT a
        confirmed registration (anyone could hold the name), so active=False -
        merge precedence keeps a holehe/blackbird confirmation when both exist."""
        return [
            Account(
                dedup_key=f"account:{p.platform.lower()}",
                title=p.platform,
                severity=Severity.LOW,
                confidence=Confidence.UNVERIFIED,
                platform=p.platform,
                url=p.url,
                active=False,
                payload=({"profile": p.profile, "links": p.links} if p.profile else {}),
            )
            for p in out.profiles_found
            if p.platform
        ]

    def run_summary(self, out: MaigretOutput) -> str:
        return (
            f"{out.found_count} profiles found across "
            f"{out.platforms_checked} platforms"
        )

    def _run(
        self, inp: UsernameInput, log: structlog.stdlib.BoundLogger
    ) -> MaigretOutput:
        profiles, checked, silent = asyncio.run(_run_async(inp))
        if silent:
            self.incomplete = (
                f"{len(silent)} of {checked} sites were not checked, such as "
                f"{', '.join(silent[:8])}"
            )
        log.info("ok", checked=checked, found=len(profiles))
        return MaigretOutput(
            username=inp.username,
            platforms_checked=checked,
            profiles_found=profiles,
            found_count=len(profiles),
        )


def _share_tls_context() -> None:
    """Maigret loads all certificates again for each site: half of its CPU time.

    Only the name `ssl` in its own module changes, because it turns the
    certificate check off.
    """
    from maigret import checking

    if checking.ssl is ssl:
        shared = ssl.create_default_context()
        checking.ssl = SimpleNamespace(
            **{**vars(ssl), "create_default_context": lambda: shared}
        )


async def _run_async(inp: UsernameInput) -> tuple[list[MaigretProfile], int, list[str]]:
    import inspect

    from maigret.checking import maigret as maigret_check
    from maigret.result import MaigretCheckStatus
    from maigret.sites import MaigretDatabase

    _share_tls_context()
    db = MaigretDatabase()
    db_file = Path(inspect.getfile(MaigretDatabase)).parent / "resources" / "data.json"
    db.load_from_path(str(db_file))

    top = int(config.get("MAIGRET_TOP_SITES"))
    site_dict = db.ranked_sites_dict(top=top, disabled=False)

    policy = get_active_policy()
    proxy = policy.proxy if policy else None
    # Maigret gets the token of these sites without the proxy
    direct = [name for name, site in site_dict.items() if proxy and site.activation]
    usable = {name: site_dict[name] for name in site_dict if name not in direct}

    # Suppress maigret's own logging
    maigret_logger = logging.getLogger("maigret")
    maigret_logger.setLevel(logging.CRITICAL)

    async def check(username: str, sites: dict) -> dict:
        found: dict = await maigret_check(
            username=username,
            site_dict=sites,
            logger=maigret_logger,
            timeout=10,
            max_connections=100,
            no_progressbar=True,
            is_parsing_enabled=True,
            proxy=proxy,
        )
        return found

    def claimed(found: dict) -> set[str]:
        return {
            site
            for site, r in found.items()
            if getattr(r.get("status"), "status", None) == MaigretCheckStatus.CLAIMED
        }

    results = await check(inp.username, usable)
    # a site that also "finds" a random username says yes to everything
    nobody = "".join(secrets.choice("bcdfghjklmnpqrstvwxz") for _ in range(10))
    suspects = {site: site_dict[site] for site in claimed(results)}
    liars = claimed(await check(nobody, suspects)) if suspects else set()

    profiles: list[MaigretProfile] = []
    hosts: set[str] = set()
    # in the order of the sites, so that each scan shows the same page of a host
    for site_name in site_dict:
        if site_name in suspects and site_name not in liars:
            result = results[site_name]
            status = result["status"]
            site_obj = result.get("site", {})
            url = result.get("url_user", "") or (
                site_obj.url.replace("{username}", inp.username)
                if hasattr(site_obj, "url")
                else ""
            )
            # this site answers on an address for programs
            url = re.sub(
                r"^https://www\.freelancer\.com/api/.*",
                f"https://www.freelancer.com/u/{inp.username}",
                url,
            )
            # one game site has a page for each of its 17 regions
            host = urlsplit(url).netloc.removeprefix("www.")
            if host and host in hosts:
                continue
            hosts.add(host)
            links = result.get("ids_links") or []
            profiles.append(
                MaigretProfile(
                    platform=re.sub(r"^OP\.GG .*", "OP.GG", site_name),
                    url=url,
                    status="CLAIMED",
                    profile={
                        k: str(v) for k, v in (status.ids_data or {}).items() if v
                    },
                    links=links if isinstance(links, list) else [],
                )
            )

    silent = direct + [
        site
        for site, r in results.items()
        if getattr(r.get("status"), "status", None) == MaigretCheckStatus.UNKNOWN
    ]
    return profiles, len(site_dict), silent
