"""The sources that a scan can run.

The company sources are in ``eidolon.pipeline.orgs``.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Callable

from pydantic import BaseModel

from eidolon.core.state import ScanState
from eidolon.sources.ai_audit import AiAudit, AiAuditInput
from eidolon.sources.base import Tool
from eidolon.sources.blackbird import Blackbird
from eidolon.sources.broker_scan import BrokerScan
from eidolon.sources.commoncrawl import CommonCrawl, CommonCrawlInput
from eidolon.sources.dehashed import Dehashed
from eidolon.sources.email_apis import EmailApis
from eidolon.sources.fec import Fec
from eidolon.sources.ghunt import Ghunt
from eidolon.sources.github import Github, GithubInput
from eidolon.sources.gravatar import Gravatar
from eidolon.sources.hibp import Hibp
from eidolon.sources.holehe import Holehe
from eidolon.sources.inputs import (
    EmailInput,
    NameInput,
    PhoneInput,
    UsernameInput,
)
from eidolon.sources.maigret import Maigret
from eidolon.sources.name_search import NameSearch
from eidolon.sources.paste import Paste
from eidolon.sources.pgp import Pgp
from eidolon.sources.phone import PhoneLookup
from eidolon.sources.phone_registers import PhoneRegisters
from eidolon.sources.public_records import PublicRecords
from eidolon.sources.sec import Sec
from eidolon.sources.state_registers import StateRegisters
from eidolon.sources.stealer import Stealer, StealerUsername
from eidolon.sources.username_apis import UsernameApis
from eidolon.sources.websites import Websites
from eidolon.sources.whoxy import Whoxy
from eidolon.sources.xposedornot import XposedOrNot
from eidolon.utils import clean_url

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class SourceSpec:
    """One source: its name in the report, its input, and what it waits for."""

    tool: type[Tool]
    label: str
    #: makes the input from the state; None = the source does not run
    input_for: Callable[[ScanState], BaseModel | None]
    #: wait for these sources, because the input comes from their results
    after: tuple[str, ...] = ()
    #: do not wait when the user gave this input kind
    early_kind: str = ""

    @property
    def name(self) -> str:
        return self.tool.name


# ── Input builders (pure functions of the scan state) ─────────────────────────


def _given(state: ScanState, kind: str) -> str:
    """The identifier of this kind, from the user or from a follow-up search."""
    return next((c.value for c in state.classifications if c.type == kind), "")


def email_input(state: ScanState) -> EmailInput | None:
    email = _given(state, "email")
    return EmailInput(email=email) if email else None


def phone_input(state: ScanState) -> PhoneInput | None:
    phone = _given(state, "phone")
    return PhoneInput(phone=phone) if phone else None


def username_input(state: ScanState) -> UsernameInput | None:
    username = _given(state, "username")
    return UsernameInput(username=username) if username else None


def likely_username_input(state: ScanState) -> UsernameInput | None:
    """The username, or a guess from the email address or from the name."""
    username = (
        _given(state, "username")
        or _given(state, "email").split("@")[0]
        or _given(state, "name").replace(" ", "").lower()
    )
    return UsernameInput(username=username) if username else None


def github_input(state: ScanState) -> GithubInput | None:
    inp = GithubInput(email=_given(state, "email"), username=_given(state, "username"))
    return inp if inp.email or inp.username else None


def resolve_name(state: ScanState) -> str | None:
    """Find the best available name for name-based sources.

    Priority:
    1. Explicit --name input from the user
    2. GHunt display name (most reliable — pulled from Google account)
    3. The name on a Gravatar profile, a PGP key or a register of the phone
    """
    if name := _given(state, "name"):
        return name

    from eidolon.core.findings import GoogleFootprint, confidence_rank

    for g in state.findings_of(GoogleFootprint):
        if g.account_name:
            logger.info("resolve_name: using GHunt name: %s", g.account_name)
            return g.account_name

    names = [
        f
        for f in state.generic_findings("footprint_element")
        if f.payload.get("element_type") == "HUMAN_NAME" and " " in f.title
    ]
    if not names:
        return None
    top = max(confidence_rank(f.confidence) for f in names)
    best = [f.title for f in names if confidence_rank(f.confidence) == top]
    # different people: a search for one of them finds a stranger's records
    people = {(n.lower().split()[0], n.lower().split()[-1]) for n in best}
    return best[0] if len(people) == 1 else None


def name_input(state: ScanState) -> NameInput | None:
    name = resolve_name(state)
    if not name:
        return None
    return NameInput(
        name=name,
        city=state.location_city or "",
        state=state.location_state or "",
        zip_code=state.location_zip or "",
    )


def name_and_state_input(state: ScanState) -> NameInput | None:
    return name_input(state) if state.location_state else None


def name_and_place_input(state: ScanState) -> NameInput | None:
    known = state.location_city or state.location_state
    return name_input(state) if known else None


def ai_audit_input(state: ScanState) -> AiAuditInput | None:
    """Platforms the target uses, from account findings."""
    from eidolon.core.findings import Account

    platforms: set[str] = set()
    for a in state.findings_of(Account):
        if a.platform:
            platforms.add(a.platform.lower().replace(" ", "_"))
    if not platforms:
        return None
    return AiAuditInput(platforms=sorted(platforms))


def commoncrawl_input(state: ScanState) -> CommonCrawlInput | None:
    """The person's web properties worth checking against Common Crawl.

    Priority (most clearly "their content" first):
      1. Personal domains the person registered (reverse-WHOIS findings).
      2. Profile URLs of proven accounts (probe URLs filtered out).

    Deduped (case-insensitive) and capped at 5 — the CDX index is rate-limited
    and we only need a representative sample of the person's footprint.
    """
    from eidolon.core.findings import Account

    targets: list[str] = []
    seen: set[str] = set()

    def add(value: str) -> None:
        v = (value or "").strip()
        if not v or v.lower() in seen:
            return
        seen.add(v.lower())
        targets.append(v)

    for f in state.generic_findings("registered_domain"):
        if f.payload.get("domain"):
            add(str(f.payload["domain"]))
    for a in state.findings_of(Account):
        if a.confidence == "confirmed" or a.active:
            add(clean_url(a.url))
    if not targets:
        return None
    return CommonCrawlInput(targets=targets[:5])


#: the sources that can give the name of the target
NAMING = ("gravatar", "github", "pgp", "phone_registers", "ghunt")

#: the sources that find accounts
ACCOUNTS = (
    "gravatar",
    "github",
    "holehe",
    "email_apis",
    "blackbird",
    "maigret",
    "username_apis",
    "name_search",
    "websites",
)

#: All sources, in the order of the report. A source comes after the ones that
#: it waits for.
REGISTRY: tuple[SourceSpec, ...] = (
    SourceSpec(Hibp, "HIBP", email_input),
    SourceSpec(XposedOrNot, "XposedOrNot", email_input),
    SourceSpec(Dehashed, "DeHashed", email_input),
    SourceSpec(Whoxy, "Whoxy", email_input),
    SourceSpec(Paste, "Paste sites", email_input),
    SourceSpec(Stealer, "Infostealer logs", email_input),
    SourceSpec(StealerUsername, "Infostealer logs by username", username_input),
    SourceSpec(PhoneLookup, "Phone", phone_input),
    SourceSpec(PhoneRegisters, "Registers with phone numbers", phone_input),
    SourceSpec(Gravatar, "Gravatar", email_input),
    SourceSpec(Github, "GitHub commits", github_input),
    SourceSpec(Pgp, "PGP keys", email_input),
    SourceSpec(Holehe, "Holehe", email_input),
    SourceSpec(EmailApis, "Email sign-up checks", email_input),
    SourceSpec(Blackbird, "Blackbird", email_input),
    SourceSpec(Maigret, "Username search (Maigret)", likely_username_input),
    SourceSpec(UsernameApis, "Username in public APIs", likely_username_input),
    SourceSpec(Ghunt, "GHunt", email_input),
    SourceSpec(BrokerScan, "People-search sites", name_input, NAMING, "name"),
    SourceSpec(PublicRecords, "Court and company records", name_input, NAMING, "name"),
    SourceSpec(Fec, "US election donations", name_input, NAMING, "name"),
    SourceSpec(Sec, "US securities filings", name_input, NAMING, "name"),
    SourceSpec(
        StateRegisters,
        "State and city registers",
        name_and_state_input,
        NAMING,
        "name",
    ),
    SourceSpec(NameSearch, "Search by real name", name_and_place_input, NAMING, "name"),
    SourceSpec(Websites, "Websites at the name", name_input, NAMING, "name"),
    SourceSpec(AiAudit, "AI Audit", ai_audit_input, ACCOUNTS),
    SourceSpec(CommonCrawl, "Common Crawl", commoncrawl_input, ("whoxy", *ACCOUNTS)),
)

LABELS = {spec.name: spec.label for spec in REGISTRY}
