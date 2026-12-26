"""The sources that a scan can run.

The company sources are in ``eidolon.pipeline.orgs``.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Callable

from pydantic import BaseModel

from eidolon.core.state import InputClassification, ScanState
from eidolon.sources.ai_audit import AiAudit, AiAuditInput
from eidolon.sources.base import Tool
from eidolon.sources.blackbird import Blackbird, BlackbirdInput
from eidolon.sources.broker_scan import BrokerScan, BrokerScanInput
from eidolon.sources.commoncrawl import CommonCrawl, CommonCrawlInput
from eidolon.sources.dehashed import Dehashed, DehashedInput
from eidolon.sources.email_apis import EmailApis
from eidolon.sources.fec import Fec, FecInput
from eidolon.sources.ghunt import Ghunt, GHuntInput
from eidolon.sources.github import Github, GithubInput
from eidolon.sources.gravatar import Gravatar, GravatarInput
from eidolon.sources.hibp import Hibp, HibpInput
from eidolon.sources.holehe import Holehe, HoleheInput
from eidolon.sources.maigret import Maigret, MaigretInput
from eidolon.sources.name_search import NameSearch, NameSearchInput
from eidolon.sources.paste import Paste, PasteInput
from eidolon.sources.pgp import Pgp, PgpInput
from eidolon.sources.phone import PhoneInput, PhoneLookup
from eidolon.sources.phone_registers import PhoneRegisters
from eidolon.sources.public_records import PublicRecords, PublicRecordsInput
from eidolon.sources.sec import Sec
from eidolon.sources.state_registers import (
    StateRegisters,
    StateRegistersInput,
)
from eidolon.sources.stealer import Stealer, StealerInput, StealerUsername
from eidolon.sources.username_apis import UsernameApis
from eidolon.sources.websites import Websites, WebsitesInput
from eidolon.sources.whoxy import Whoxy, WhoxyInput
from eidolon.sources.xposedornot import XposedOrNot, XposedOrNotInput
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


def _classification(state: "ScanState", kind: str) -> "InputClassification | None":
    return next((c for c in state.classifications if c.type == kind), None)


def _email(state: "ScanState") -> str | None:
    c = _classification(state, "email")
    return c.value if c else None


def xposedornot_input(state: "ScanState") -> XposedOrNotInput | None:
    email = _email(state)
    return XposedOrNotInput(email=email) if email else None


def hibp_input(state: "ScanState") -> HibpInput | None:
    email = _email(state)
    return HibpInput(value=email) if email else None


def email_input(state: "ScanState") -> DehashedInput | None:
    email = _email(state)
    return DehashedInput(email=email) if email else None


def whoxy_input(state: "ScanState") -> WhoxyInput | None:
    email = _email(state)
    return WhoxyInput(email=email) if email else None


def paste_input(state: "ScanState") -> PasteInput | None:
    email = _email(state)
    return PasteInput(email=email) if email else None


def stealer_input(state: "ScanState") -> StealerInput | None:
    email = _email(state)
    return StealerInput(email=email) if email else None


def stealer_username_input(state: "ScanState") -> StealerInput | None:
    username = _classification(state, "username")
    return StealerInput(username=username.value) if username else None


def holehe_input(state: "ScanState") -> HoleheInput | None:
    email = _email(state)
    return HoleheInput(email=email) if email else None


def blackbird_input(state: "ScanState") -> BlackbirdInput | None:
    email = _email(state)
    return BlackbirdInput(email=email) if email else None


def ghunt_input(state: "ScanState") -> GHuntInput | None:
    email = _email(state)
    return GHuntInput(email=email) if email else None


def phone_lookup_input(state: "ScanState") -> PhoneInput | None:
    c = _classification(state, "phone")
    return PhoneInput(phone=c.value) if c else None


def gravatar_input(state: "ScanState") -> GravatarInput | None:
    email = _email(state)
    return GravatarInput(email=email) if email else None


def github_input(state: "ScanState") -> GithubInput | None:
    email, username = _email(state), _classification(state, "username")
    if not email and not username:
        return None
    return GithubInput(email=email or "", username=username.value if username else "")


def pgp_input(state: "ScanState") -> PgpInput | None:
    email = _email(state)
    return PgpInput(email=email) if email else None


def maigret_input(state: "ScanState") -> MaigretInput | None:
    for kind in ("username", "email", "name"):
        if c := _classification(state, kind):
            username = c.value.split("@")[0]
            if kind == "name":
                username = username.replace(" ", "").lower()
            return MaigretInput(username=username)
    return None


def resolve_name(state: "ScanState") -> str | None:
    """Find the best available name for name-based sources.

    Priority:
    1. Explicit --name input from the user
    2. GHunt display name (most reliable — pulled from Google account)
    3. The name on a Gravatar profile, a PGP key or a register of the phone
    """
    name_classification = _classification(state, "name")
    if name_classification:
        return name_classification.value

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


def broker_scan_input(state: "ScanState") -> BrokerScanInput | None:
    name = resolve_name(state)
    if not name:
        return None
    return BrokerScanInput(
        input_type="name",
        value=name,
        city=state.location_city,
        state=state.location_state,
        zip_code=state.location_zip,
    )


def public_records_input(state: "ScanState") -> PublicRecordsInput | None:
    name = resolve_name(state)
    if not name:
        return None
    return PublicRecordsInput(
        name=name, city=state.location_city, state=state.location_state
    )


def fec_input(state: "ScanState") -> FecInput | None:
    name = resolve_name(state)
    if not name:
        return None
    return FecInput(
        name=name,
        city=state.location_city or "",
        state=state.location_state or "",
        zip_code=state.location_zip or "",
    )


def state_registers_input(state: "ScanState") -> StateRegistersInput | None:
    name = resolve_name(state)
    region = state.location_state or ""
    if not name or not region:
        return None
    return StateRegistersInput(
        name=name,
        city=state.location_city or "",
        state=region,
        zip_code=state.location_zip or "",
    )


def name_search_input(state: "ScanState") -> NameSearchInput | None:
    name = resolve_name(state)
    if not name or not (state.location_city or state.location_state):
        return None
    return NameSearchInput(
        name=name, city=state.location_city or "", state=state.location_state or ""
    )


def websites_input(state: "ScanState") -> WebsitesInput | None:
    name = resolve_name(state)
    if not name:
        return None
    return WebsitesInput(
        name=name, city=state.location_city or "", state=state.location_state or ""
    )


def ai_audit_input(state: "ScanState") -> AiAuditInput | None:
    """Platforms the target uses, from account findings."""
    from eidolon.core.findings import Account

    platforms: set[str] = set()
    for a in state.findings_of(Account):
        if a.platform:
            platforms.add(a.platform.lower().replace(" ", "_"))
    if not platforms:
        return None
    return AiAuditInput(platforms=sorted(platforms))


def commoncrawl_input(state: "ScanState") -> CommonCrawlInput | None:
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
    SourceSpec(Hibp, "HIBP", hibp_input),
    SourceSpec(XposedOrNot, "XposedOrNot", xposedornot_input),
    SourceSpec(Dehashed, "DeHashed", email_input),
    SourceSpec(Whoxy, "Whoxy", whoxy_input),
    SourceSpec(Paste, "Paste sites", paste_input),
    SourceSpec(Stealer, "Infostealer logs", stealer_input),
    SourceSpec(StealerUsername, "Infostealer logs by username", stealer_username_input),
    SourceSpec(PhoneLookup, "Phone", phone_lookup_input),
    SourceSpec(PhoneRegisters, "Registers with phone numbers", phone_lookup_input),
    SourceSpec(Gravatar, "Gravatar", gravatar_input),
    SourceSpec(Github, "GitHub commits", github_input),
    SourceSpec(Pgp, "PGP keys", pgp_input),
    SourceSpec(Holehe, "Holehe", holehe_input),
    SourceSpec(EmailApis, "Email sign-up checks", holehe_input),
    SourceSpec(Blackbird, "Blackbird", blackbird_input),
    SourceSpec(Maigret, "Username search (Maigret)", maigret_input),
    SourceSpec(UsernameApis, "Username in public APIs", maigret_input),
    SourceSpec(Ghunt, "GHunt", ghunt_input),
    SourceSpec(BrokerScan, "People-search sites", broker_scan_input, NAMING, "name"),
    SourceSpec(
        PublicRecords, "Court and company records", public_records_input, NAMING, "name"
    ),
    SourceSpec(Fec, "US election donations", fec_input, NAMING, "name"),
    SourceSpec(Sec, "US securities filings", fec_input, NAMING, "name"),
    SourceSpec(
        StateRegisters,
        "State and city registers",
        state_registers_input,
        NAMING,
        "name",
    ),
    SourceSpec(NameSearch, "Search by real name", name_search_input, NAMING, "name"),
    SourceSpec(Websites, "Websites at the name", websites_input, NAMING, "name"),
    SourceSpec(AiAudit, "AI Audit", ai_audit_input, ACCOUNTS),
    SourceSpec(CommonCrawl, "Common Crawl", commoncrawl_input, ("whoxy", *ACCOUNTS)),
)

LABELS = {spec.name: spec.label for spec in REGISTRY}
