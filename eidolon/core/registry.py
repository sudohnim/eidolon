"""The source registry (REFACTOR.5): every source the scan can run.

One ``SourceSpec`` per source: the Tool factory, the input kinds it consumes,
the ``input_for`` builder that derives the tool's input from the scan state
(None = not applicable to this scan, so the source is absent from coverage), and
the sources whose results that input needs (``after``). Everything else starts
at once.

Adding a source = one SourceSpec here + the tool (with ``to_findings`` /
``run_summary``). No consumer (analysis, report, state) changes — pinned by
the decoupling test.

The input builders are pure functions of the scan state; they may read the
findings of the sources in ``after``. The company and website sources run
later, in ``eidolon.pipeline.orgs``.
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

InputBuilder = Callable[["ScanState"], "BaseModel | None"]


@dataclass(frozen=True)
class SourceSpec:
    """One source: how to build it, when it runs, what it consumes."""

    name: str
    factory: Callable[[], Tool]
    input_kinds: tuple[str, ...]
    #: derives the tool input from the scan state; None = not applicable
    input_for: InputBuilder | None = None
    #: wait for these sources, because the input comes from their results
    after: tuple[str, ...] = ()
    #: do not wait when the user gave this input kind
    early_kind: str = ""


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

#: The complete source registry. A source comes after the ones that it waits for.
REGISTRY: tuple[SourceSpec, ...] = (
    SourceSpec("hibp", Hibp, ("email",), hibp_input),
    SourceSpec("xposedornot", XposedOrNot, ("email",), xposedornot_input),
    SourceSpec("dehashed", Dehashed, ("email",), email_input),
    SourceSpec("whoxy", Whoxy, ("email",), whoxy_input),
    SourceSpec("paste", Paste, ("email",), paste_input),
    SourceSpec("stealer", Stealer, ("email",), stealer_input),
    SourceSpec(
        "stealer_username", StealerUsername, ("username",), stealer_username_input
    ),
    SourceSpec("phone_lookup", PhoneLookup, ("phone",), phone_lookup_input),
    SourceSpec("phone_registers", PhoneRegisters, ("phone",), phone_lookup_input),
    SourceSpec("gravatar", Gravatar, ("email",), gravatar_input),
    SourceSpec("github", Github, ("email", "username"), github_input),
    SourceSpec("pgp", Pgp, ("email",), pgp_input),
    SourceSpec("holehe", Holehe, ("email",), holehe_input),
    SourceSpec("email_apis", EmailApis, ("email",), holehe_input),
    SourceSpec("blackbird", Blackbird, ("email",), blackbird_input),
    SourceSpec("maigret", Maigret, ("email", "name", "username"), maigret_input),
    SourceSpec(
        "username_apis", UsernameApis, ("email", "name", "username"), maigret_input
    ),
    SourceSpec("ghunt", Ghunt, ("email",), ghunt_input),
    SourceSpec(
        "broker_scan",
        BrokerScan,
        ("email", "phone", "name", "org"),
        broker_scan_input,
        after=NAMING,
        early_kind="name",
    ),
    SourceSpec(
        "public_records",
        PublicRecords,
        ("email", "phone", "name", "org"),
        public_records_input,
        after=NAMING,
        early_kind="name",
    ),
    SourceSpec(
        "fec",
        Fec,
        ("email", "phone", "name", "org"),
        fec_input,
        after=NAMING,
        early_kind="name",
    ),
    SourceSpec(
        "sec",
        Sec,
        ("email", "phone", "name", "org"),
        fec_input,
        after=NAMING,
        early_kind="name",
    ),
    SourceSpec(
        "state_registers",
        StateRegisters,
        ("email", "phone", "name", "org"),
        state_registers_input,
        after=NAMING,
        early_kind="name",
    ),
    SourceSpec(
        "name_search",
        NameSearch,
        ("email", "phone", "name", "org"),
        name_search_input,
        after=NAMING,
        early_kind="name",
    ),
    SourceSpec(
        "websites",
        Websites,
        ("email", "phone", "name", "org"),
        websites_input,
        after=NAMING,
        early_kind="name",
    ),
    SourceSpec(
        "ai_audit",
        AiAudit,
        ("email", "phone", "name", "org"),
        ai_audit_input,
        after=ACCOUNTS,
    ),
    SourceSpec(
        "commoncrawl",
        CommonCrawl,
        ("email", "phone", "name", "org"),
        commoncrawl_input,
        after=("whoxy", *ACCOUNTS),
    ),
)
