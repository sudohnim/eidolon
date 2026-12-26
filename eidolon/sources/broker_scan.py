"""Data brokers: the people-search sites that show a person.

``BrokerScan`` asks three vendors (Apify, and FastPeopleSearch and
TruePeopleSearch through Scrapfly) and keeps one result per site. The schemas are
here, so that a vendor module can import them; the vendors are imported late.
"""

import re
from typing import Literal

import structlog
from pydantic import BaseModel

from eidolon.core.findings import (
    BrokerExposure,
    BrokerRecord,
    Confidence,
    Finding,
    Severity,
)
from eidolon.core.logging import get_logger
from eidolon.sources.base import Tool


class BrokerScanInput(BaseModel):
    input_type: Literal["email", "phone", "name", "org"]
    value: str
    city: str | None = None
    state: str | None = None
    zip_code: str | None = None


class BrokerProfile(BaseModel):
    broker_name: str
    broker_domain: str
    source: Literal["apify", "scrapfly"]
    profile_url: str | None
    data_found: list[str]
    confidence: Literal["high", "medium", "low"]
    optout_url: str
    #: the person on the card; None when the vendor gives no details
    record: BrokerRecord | None = None


class BrokerProfilesOutput(BaseModel):
    """A single vendor's profiles."""

    profiles: list[BrokerProfile] = []


class BrokerScanOutput(BaseModel):
    brokers_found: list[BrokerProfile] = []
    #: broker domain -> every matching person on that site
    records: dict[str, list[BrokerRecord]] = {}


# Maps full state names to 2-letter abbreviations for broker URL slugs
_STATE_ABBREVS = {
    "alabama": "al",
    "alaska": "ak",
    "arizona": "az",
    "arkansas": "ar",
    "california": "ca",
    "colorado": "co",
    "connecticut": "ct",
    "delaware": "de",
    "florida": "fl",
    "georgia": "ga",
    "hawaii": "hi",
    "idaho": "id",
    "illinois": "il",
    "indiana": "in",
    "iowa": "ia",
    "kansas": "ks",
    "kentucky": "ky",
    "louisiana": "la",
    "maine": "me",
    "maryland": "md",
    "massachusetts": "ma",
    "michigan": "mi",
    "minnesota": "mn",
    "mississippi": "ms",
    "missouri": "mo",
    "montana": "mt",
    "nebraska": "ne",
    "nevada": "nv",
    "new hampshire": "nh",
    "new jersey": "nj",
    "new mexico": "nm",
    "new york": "ny",
    "north carolina": "nc",
    "north dakota": "nd",
    "ohio": "oh",
    "oklahoma": "ok",
    "oregon": "or",
    "pennsylvania": "pa",
    "rhode island": "ri",
    "south carolina": "sc",
    "south dakota": "sd",
    "tennessee": "tn",
    "texas": "tx",
    "utah": "ut",
    "vermont": "vt",
    "virginia": "va",
    "washington": "wa",
    "west virginia": "wv",
    "wisconsin": "wi",
    "wyoming": "wy",
    "district of columbia": "dc",
}


def state_to_abbrev(state: str) -> str:
    """Convert full state name or abbreviation to 2-letter lowercase slug."""
    s = state.strip().lower()
    if len(re.sub(r"[^a-z]", "", s)) == 2:
        return re.sub(r"[^a-z]", "", s)
    return _STATE_ABBREVS.get(s, s[:2])


def _same_name(target: str, found: str) -> bool:
    """Whether the first and last name of the target are in the found name."""
    want = re.findall(r"[^\W\d_]+", target.lower())
    return {want[0], want[-1]} <= set(re.findall(r"[^\W\d_]+", found.lower()))


class BrokerScan(Tool[BrokerScanInput, BrokerScanOutput]):
    """Composite source: fan out across broker vendors, dedupe, score."""

    name = "broker_scan"
    input_schema = BrokerScanInput
    output_schema = BrokerScanOutput
    input_type = "name"
    #: multi-vendor composite (apify + scrapfly scrapes) — no single host
    vendor = ""

    def run(self, inp: BrokerScanInput) -> BrokerScanOutput:
        # Composite: no single fixture to load in TEST_MODE — each vendor tool
        # loads its own, so always run the real aggregation path.
        log = get_logger(f"eidolon.sources.{self.name}").bind(tool=self.name)
        return self._run(inp, log)

    def _input_type(
        self, inp: BrokerScanInput
    ) -> Literal["email", "phone", "name", "org"]:
        return inp.input_type

    def _input_value(self, inp: BrokerScanInput) -> str:
        return inp.value

    def _run(
        self, inp: BrokerScanInput, log: structlog.stdlib.BoundLogger
    ) -> BrokerScanOutput:
        # Broker scanning is only meaningful for name inputs (brokers list by
        # name + address), so non-name inputs return an empty result.
        if inp.input_type != "name":
            return BrokerScanOutput()

        # Lazy import keeps the vendor ↔ shared-models dependency acyclic.
        from eidolon.sources.apify import Apify
        from eidolon.sources.fastpeoplesearch import FastPeopleSearch
        from eidolon.sources.truepeoplesearch import TruePeopleSearch

        all_profiles: list[BrokerProfile] = []
        for out in self._run_vendors(
            [(Apify(), inp), (FastPeopleSearch(), inp), (TruePeopleSearch(), inp)]
        ):
            if out:
                all_profiles.extend(out.profiles)

        # De-duplicate by broker domain
        seen: set[str] = set()
        deduped: list[BrokerProfile] = []
        records: dict[str, list[BrokerRecord]] = {}
        for p in all_profiles:
            if p.record and not _same_name(inp.value, p.record.name):
                continue
            if p.record:
                records.setdefault(p.broker_domain, []).append(p.record)
            if p.broker_domain not in seen:
                seen.add(p.broker_domain)
                deduped.append(p)

        return BrokerScanOutput(brokers_found=deduped, records=records)

    def to_findings(self, out: BrokerScanOutput) -> list[Finding]:
        """One BrokerExposure per broker holding a profile — removable by
        construction, carrying the deterministic opt-out path."""
        severity_by_confidence = {
            "high": Severity.HIGH,
            "medium": Severity.MEDIUM,
            "low": Severity.LOW,
        }
        findings: list[Finding] = []
        for p in out.brokers_found:
            findings.append(
                BrokerExposure(
                    dedup_key=f"broker:{p.broker_domain}",
                    title=p.broker_name or p.broker_domain,
                    severity=severity_by_confidence.get(p.confidence, Severity.MEDIUM),
                    broker=p.broker_name,
                    domain=p.broker_domain,
                    opt_out_url=p.optout_url,
                    data_points=list(p.data_found),
                    records=out.records.get(p.broker_domain, []),
                    # name + location match: plausible, identity not verified
                    confidence=Confidence.POSSIBLE,
                )
            )
        return findings

    def run_summary(self, out: BrokerScanOutput) -> str:
        return f"{len(out.brokers_found)} brokers"
