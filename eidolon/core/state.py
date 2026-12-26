from datetime import datetime, timezone
from typing import Literal, TypeVar

from pydantic import BaseModel, Field

from eidolon.config import SOURCE_KEYS, is_test_mode
from eidolon.core.assets import Asset
from eidolon.core.authorization import Authorization
from eidolon.core.findings import Confidence, Finding, FindingUnion, Provenance

F = TypeVar("F", bound=Finding)


class InputClassification(BaseModel):
    type: Literal["email", "phone", "name", "org", "scope", "username", "company"]
    value: str


class SourceResult(BaseModel):
    """What one source gave.

    ``skipped`` means that it did not run, for example because its key is missing.
    That is not the same as ``ok`` without findings.
    """

    name: str = ""
    status: Literal["ok", "skipped", "error"] = "ok"
    findings: list[FindingUnion] = []
    #: why it is skipped, failed or incomplete
    detail: str | None = None
    #: its own line about the run, e.g. "3 breaches"
    summary: str = ""
    #: env var -> "missing" or "rejected"; set on "ok" when one vendor is locked
    locked_keys: dict[str, str] = {}
    #: None when the source did not run
    evidence: Provenance | None = None
    #: the typed answer, until ``collect()`` makes the findings; it is not saved
    output: BaseModel | None = Field(default=None, exclude=True, repr=False)


class MitreTechnique(BaseModel):
    """One MITRE ATT&CK technique that a finding makes possible."""

    technique_id: str = ""  # "T1555"
    name: str = ""  # "Credentials from Password Stores"
    headline: str = ""  # plain-English title for non-technical readers
    tactic: str = ""  # "Credential Access"
    severity: Literal["critical", "high", "medium", "low"] = "medium"
    what_it_is: str = ""  # plain-English: what the technique is
    why_this_finding: str = ""  # plain-English: why our finding enables it
    url: str = ""  # official attack.mitre.org page
    evidence: list[str] = []  # findings that map to this technique


class CorrelationRun(BaseModel):
    """One executed correlation pivot, as a consumer-readable record.

    The pivot's findings already merged into ``state.findings``; this carries
    the run-level facts (what value was pivoted on, what the re-run reported).
    """

    pivot_type: str = ""
    value: str = ""
    source: str = ""
    status: Literal["ok", "skipped", "error"] = "ok"
    summary: str = ""
    detail: str = ""


class Selector(BaseModel):
    """One identifier the scan searched on, and how much it belongs to the target.

    Entity resolution starts here: an OPERATOR-SUPPLIED selector is the target by
    definition (CONFIRMED). A DERIVED one — a username guessed from an email
    local-part, a name lifted from a third-party profile — is a hypothesis until
    something verifies it, so it starts UNVERIFIED.

    The load-bearing rule: **a finding is never more confident than the selector
    that produced it.** That is what stops a guessed handle's 49 hits from being
    presented as the target's accounts.
    """

    kind: str = ""  # email / phone / name / username / other
    value: str = ""
    origin: Literal["input", "derived"] = "input"
    #: the selector this one was derived from (empty for inputs)
    derived_from: str = ""
    #: how it was derived, e.g. "email local-part"
    derivation: str = ""
    confidence: Confidence = Confidence.UNVERIFIED


class OrgLead(BaseModel):
    """A company or website tied to the person, and how the scan found it."""

    kind: Literal["domain", "company"]
    value: str
    link: str = ""
    #: only a strong lead gets a lookup; a weak one can belong to someone else
    strong: bool = False
    looked_up: bool = False
    facts: list[str] = []


class ScanDiff(BaseModel):
    """What changed since the previous scan of this target.

    ``compared`` is False on a first-ever scan — distinct from "compared and
    nothing changed", which a bare empty diff could not express.
    """

    compared: bool = False
    new_findings: list[str] = []
    resolved_findings: list[str] = []
    unchanged_count: int = 0
    #: absent now, but a source that found them did not finish this time
    unchecked_findings: list[FindingUnion] = []


class KnownFacts(BaseModel):
    """What the user knows about the target. It is only compared with the
    results: no source gets it."""

    employers: list[str] = []
    schools: list[str] = []
    #: a city, state or country where the target lived before
    past_places: list[str] = []
    middle_name: str = ""
    birth_year: int | None = None


class StaffScan(BaseModel):
    """The result of the personal scan of one person at the company."""

    email: str
    scan_id: str
    risk_score: int | None = None
    risk_level: str = ""
    top_risks: list[str] = []


HideKind = Literal["address", "phone", "email", "name", "employer", "relatives"]


class PathStep(BaseModel):
    """One page on a path, and how a stranger gets there."""

    page: str
    label: str
    url: str = ""
    #: "same username as your GitHub profile"
    why: list[str] = []
    sources: list[str] = []


class LeakPath(BaseModel):
    """How a stranger gets from a fact that they know to one that is private."""

    id: str
    start: str
    hide: HideKind
    #: the private fact, as the last page shows it
    shown: str
    steps: list[PathStep]
    #: undecided: a page on the path can be about another person
    status: Literal["open", "closed", "unchecked", "undecided"] = "open"
    #: False: no change by the user can break it
    fixable: bool = True
    closed_on: str = ""
    #: it was closed before
    back: bool = False


class Action(BaseModel):
    """One change that breaks one or more paths."""

    id: str
    title: str
    how: str = ""
    url: str = ""
    #: the GitHub profile fields that the tool can clear
    github: list[str] = []
    paths: list[str] = []
    #: done: the user did it; proven: a later scan does not find the path
    status: Literal["open", "done", "proven", "skipped"] = "open"
    days: int = 1
    done_on: str = ""
    check_on: str = ""


class WhatIsKnown(BaseModel):
    """The facts about the target, one group of the report for each field."""

    handles_and_usernames: list[str] = Field(default=[], title="Your Usernames")
    platforms_with_accounts: list[str] = Field(default=[], title="Accounts Found")
    recovery_hints: list[str] = Field(
        default=[], title="What a Site Shows Before the Login"
    )
    physical_data: list[str] = Field(default=[], title="Addresses and Phone Numbers")
    credentials_exposed: list[str] = Field(
        default=[], title="Passwords That Have Leaked"
    )
    google_footprint: list[str] = Field(default=[], title="Your Google Account")
    breach_history: list[str] = Field(default=[], title="Data Breaches")


class Remediation(BaseModel):
    """What to do, one group of the report for each field, in this order."""

    malware_cleanup: list[str] = Field(default=[], title="Clean Your Computer First")
    change_passwords: list[str] = Field(default=[], title="Change Passwords")
    enable_2fa: list[str] = Field(default=[], title="Turn On Two-Step Login")
    public_registers: list[str] = Field(default=[], title="Public Records")
    identity_fraud_prevention: list[str] = Field(
        default=[], title="Watch for Identity Theft"
    )
    credit_freeze: list[str] = Field(default=[], title="Freeze Your Credit")
    sim_swap_hardening: list[str] = Field(default=[], title="Protect Your Phone Number")
    account_hygiene: list[str] = Field(default=[], title="Your Accounts")
    data_removals: list[str] = Field(
        default=[], title="Ask Companies to Delete Your Data"
    )
    broker_optouts: list[str] = Field(
        default=[], title="Remove Yourself From People-Search Sites"
    )
    monitoring: list[str] = Field(default=[], title="Stay Informed")


class AnalysisResult(BaseModel):
    """What the findings mean. A company scan has only the risks."""

    overall_risk_score: int | None = None
    overall_risk_level: Literal["high", "medium", "low", ""] = ""
    identity_summary: str = ""
    what_is_known: WhatIsKnown = WhatIsKnown()
    top_risks: list[str] = []
    remediation: Remediation = Remediation()


class Found(BaseModel):
    """What the sources gave. No answer of the user changes it."""

    findings: list[FindingUnion] = []
    selectors: list[Selector] = []


class ScanState(BaseModel):
    """The scan's state: classifications in, the Finding domain out.

    ``findings`` is the single source of truth for every consumer;
    ``results`` carries the per-source run envelopes (coverage + summaries);
    ``mitre_techniques`` is the deterministic threat-model analysis.
    """

    run_id: str = ""
    scanned_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    #: the results are the fixtures of the tests, not facts about the person
    test_data: bool = Field(default_factory=is_test_mode)
    authorization: Authorization | None = None
    classifications: list[InputClassification] = []
    #: every identifier searched on, input vs derived (entity resolution)
    selectors: list[Selector] = []
    #: profile links and addresses that the user marked as theirs, or not
    mine: list[str] = []
    not_mine: list[str] = []
    known: KnownFacts = KnownFacts()
    #: the results that the user rejected: they describe another person
    rejected: list[FindingUnion] = []
    #: what must stay private, and the facts that a stranger starts from
    hide: list[HideKind] = []
    start_from: list[str] = []
    paths: list[LeakPath] = []
    actions: list[Action] = []
    location_city: str | None = None
    location_state: str | None = None
    location_zip: str | None = None
    correlation_runs: list[CorrelationRun] = []
    org_leads: list[OrgLead] = []
    #: the inventory of a company scan
    assets: list[Asset] = []
    #: the personal scans that a company scan started
    staff: list[StaffScan] = []
    findings: list[FindingUnion] = []
    #: each answer of the user judges these results again
    found: Found | None = None
    #: run-to-run monitoring result (what appeared/disappeared since last scan)
    diff: ScanDiff | None = None
    results: dict[str, SourceResult] = {}
    #: failed source -> date of the earlier results that this scan uses
    carried: dict[str, str] = {}
    mitre_techniques: list[MitreTechnique] = []
    analysis_result: AnalysisResult = AnalysisResult()

    # ── Finding-domain read API ──────────────────────────────────────────────
    def findings_of(self, cls: type[F]) -> list[F]:
        """All findings of one subtype."""
        return [f for f in self.findings if isinstance(f, cls)]

    def generic_findings(self, kind: str) -> list[Finding]:
        """Base findings of one generic kind (the payload-carrying concepts:
        footprint_element, registered_domain, web_presence)."""
        # isinstance narrows the discriminated union to the base type (every
        # member IS a Finding; the check is for the type checker).
        return [f for f in self.findings if isinstance(f, Finding) and f.kind == kind]

    @property
    def warning(self) -> str:
        return (
            "TEST DATA: TEST_MODE is on, so each result here is invented."
            if self.test_data
            else ""
        )

    def locked_sources(self) -> list[tuple[str, str]]:
        """(source, how to turn it on) per missing or rejected key."""
        locked = {k: v for r in self.results.values() for k, v in r.locked_keys.items()}
        return [
            (
                v.opens,
                (
                    f"SKIPPED. {key} is not set. "
                    if locked[key] == "missing"
                    else f"SKIPPED. The vendor rejected {key}: renew or replace it. "
                )
                + f"{v.plan}: {v.url}",
            )
            for key, v in SOURCE_KEYS.items()
            if key in locked
        ]

    def skipped_sources(self) -> list[str]:
        """One line per source that did not run, locked keys first."""
        return [f"{source}: {how}" for source, how in self.locked_sources()] + [
            f"{r.name}: SKIPPED. {r.detail or 'not checked'}"
            for r in self.results.values()
            if r.status == "skipped" and not r.locked_keys
        ]

    def failure(self, name: str) -> str:
        """What the failure of a source means, and why it failed."""
        meaning = "The result is unknown."
        if date := self.carried.get(name):
            meaning = f"This report uses its results from {date}."
        reason = self._reason(name, self.results[name].detail)
        return f"FAILED. {meaning}" + (f" Reason: {reason}" if reason else "")

    @staticmethod
    def _reason(name: str, detail: str | None) -> str:
        reason = str(detail or "").removeprefix(f"{name} error: ")
        return reason.partition("\n")[0][:150]

    def failed_leads(self) -> dict[str, str]:
        """The follow-up searches that failed, with the reason."""
        return {
            f"{run.source} for {run.value}": self._reason(run.source, run.detail)
            for run in self.correlation_runs
            if run.status == "error"
        }

    def unfinished(self) -> set[str]:
        """The sources that did not give a full answer to each question."""
        runs = [(r.name, r.status, r.detail) for r in self.results.values()]
        runs += [(r.source, r.status, r.detail) for r in self.correlation_runs]
        return {name for name, status, detail in runs if status != "ok" or detail}

    def failed_sources(self) -> list[str]:
        """One line per source that failed, so its result is unknown."""
        return [
            f"{name}: {self.failure(name)}"
            for name, r in self.results.items()
            if r.status == "error"
        ] + [
            f"{lead}: FAILED. The result is unknown."
            + (f" Reason: {reason}" if reason else "")
            for lead, reason in self.failed_leads().items()
        ]
