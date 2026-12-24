"""Build the compact LLM input digest from scan findings."""

from collections import defaultdict
from typing import Any

from eidolon.analysis.facts import (
    _ID_NUMBERS,
    _addresses,
    _handles,
    area_records,
    breaches_that_lost,
    newest_breaches,
    password_storage,
)
from eidolon.core.findings import (
    Account,
    Breach,
    BrokerExposure,
    CorporateRecord,
    CourtRecord,
    Credential,
    ExposedHost,
    GoogleFootprint,
    InfostealerLog,
    Vulnerability,
)
from eidolon.core.state import ScanState

NO_FINDINGS = "No findings."


def build_narrative_digest(state: ScanState) -> str:
    """The digest, then the register entries and the profiles that are not proven."""
    digest = _build_analysis_digest(state)
    records = area_records(state)
    proven = [r for r in records if r.confidence == "confirmed"]
    maybe = [f"{r.register_name}: {r.shows}" for r in records if r not in proven] + [
        f"{a.platform} profile"
        for a in state.findings_of(Account)
        if a.confidence == "possible"
    ]
    maybe += [
        f"{p.payload['register_name']}: phone number of {p.title}"
        for p in state.generic_findings("phone_record")
    ]
    lines = []
    if proven:
        lines.append("PUBLIC REGISTERS THAT SHOW YOUR ADDRESS OR JOB:")
        lines += [f"  - {r.register_name}: {r.shows}" for r in proven[:10]]
    if maybe:
        lines.append("NOT PROVEN, CAN BELONG TO ANOTHER PERSON:")
        lines += [f"  - {m}" for m in maybe[:10]]
    if not lines:
        return digest
    return "\n".join([] if digest == NO_FINDINGS else [digest, ""]) + "\n".join(lines)


def _lost_data(state: ScanState) -> list[str]:
    """How many breaches lost each type of data, passwords and ID numbers first.

    From a list of breaches a small model only repeats the first names.
    """
    breaches = newest_breaches(state)
    if not breaches:
        return []
    passwords = breaches_that_lost(state, "password")
    ids = breaches_that_lost(state, _ID_NUMBERS)
    plain = sum(password_storage(b)[1] == "in plain text" for b in passwords)
    groups = {
        "passwords": passwords,
        "ID numbers": ids,
        "home addresses": breaches_that_lost(state, "physical address"),
        "phone numbers": breaches_that_lost(state, "phone number"),
        "dates of birth": breaches_that_lost(state, "dates? of birth"),
    }
    names = [f"{b.title} ({b.breach_date or 'date unknown'})" for b in breaches]
    # a small model gives each loss the names of the first line
    few = f": {', '.join(names)}" if len(names) < 4 else ""
    lines = [f"{len(breaches)} breaches with your data{few}"]
    for what, lost in groups.items():
        if lost:
            line = f"{len(lost)} of them lost {what}"
            if lost in (passwords, ids):
                line += f", such as {', '.join(b.title for b in lost[:3])}"
            lines.append(line)
        if lost and what == "passwords" and plain:
            lines.append(f"{plain} of those kept the passwords in plain text")
    return lines


def _build_analysis_digest(state: ScanState) -> str:
    """Construct a compact text digest of all findings for the LLM."""
    # a guessed username or a name match can be a stranger's
    known: list[Any] = state.findings
    findings = [
        f
        for f in known
        if f.confidence != "unverified"
        # the user gave the number, so its digits are not a finding
        and f.kind not in ("person_record", "phone_intel")
        and getattr(f, "active", None) is not False
    ]
    if not findings:
        return NO_FINDINGS

    buckets: dict[str, list[str]] = defaultdict(list)

    def add(kind: str, line: str) -> None:
        buckets[kind].append(line)

    for f in findings:
        if isinstance(f, Breach):
            continue
        elif isinstance(f, Credential):
            leaked = [
                what
                for what, value in (
                    ("plaintext password", f.password),
                    ("password hash", f.password_hash),
                    ("address", f.address),
                    ("phone", f.phone),
                )
                if value
            ]
            user = f.username or f.email
            add("credential", f"{f.source_breach}: {user} ({', '.join(leaked)})")
        elif isinstance(f, Account):
            add("account", f.platform)
        elif isinstance(f, BrokerExposure):
            add("broker", f"{f.broker}: {', '.join(f.data_points)}")
        elif isinstance(f, InfostealerLog):
            add("infostealer", f"{f.malware_family} on {f.computer_name}")
        elif isinstance(f, GoogleFootprint):
            add("google", f"{f.account_name}: {', '.join(f.services)}")
        elif isinstance(f, ExposedHost):
            add("host", f"{f.ip}: ports {', '.join(str(p) for p in f.ports)}")
        elif isinstance(f, Vulnerability) and (f.exploited or (f.cvss or 0) >= 7):
            use = ", attackers use it now" if f.exploited else ""
            add("vulnerability", f"{f.title} on {', '.join(f.hosts)}{use}")
        elif isinstance(f, CourtRecord):
            add("court", f"{f.case_name} ({f.court}, {f.date_filed})")
        elif isinstance(f, CorporateRecord):
            add("company", f"{f.role} at {f.company_name}")
        elif f.kind == "phone_complaints":
            add("phone", f.title)
        elif f.kind == "registered_domain":
            add("domain", f.title)
        elif f.kind == "web_presence":
            add("web", str(f.payload.get("target", f.title)))

    buckets["breach"] = _lost_data(state)

    # Build the digest string
    lines = ["SCAN FINDINGS DIGEST", "=" * 20, ""]
    for kind in [
        "breach",
        "credential",
        "account",
        "broker",
        "infostealer",
        "phone",
        "google",
        "host",
        "vulnerability",
        "court",
        "company",
        "domain",
        "web",
    ]:
        if buckets[kind]:
            count = "" if kind == "breach" else f" ({len(buckets[kind])})"
            lines.append(f"{kind.upper()}{count}:")
            for item in buckets[kind][:20]:  # cap per kind
                lines.append(f"  - {item}")
            if len(buckets[kind]) > 20:
                lines.append(f"  ... and {len(buckets[kind]) - 20} more")
            lines.append("")

    handles = _handles(state)
    if handles:
        lines += [f"HANDLES ({len(handles)}):", "  " + ", ".join(handles[:20]), ""]
    addresses = _addresses(state)
    if addresses:
        lines += [f"ADDRESSES ({len(addresses)}):", "  " + "; ".join(addresses[:10])]

    return "\n".join(lines)
