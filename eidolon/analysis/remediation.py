"""Deterministic remediation: what-to-do items derived from findings.

The LLM writes narrative only; the remediation checklist is built entirely
from scan state here (deterministic sections win). ``_finalize_remediation``
merges any LLM-provided items into the gaps the rules don't cover.
"""

from __future__ import annotations

from typing import cast

from eidolon.analysis.facts import (
    _active_accounts,
    _addresses,
    _has_address,
    area_records,
)
from eidolon.analysis.normalize import _stringify
from eidolon.core.findings import (
    Account,
    Breach,
    BrokerExposure,
    Credential,
    InfostealerLog,
    PhoneIntel,
)
from eidolon.core.state import ScanState
from eidolon.sources.broker_scan import _STATE_ABBREVS, state_to_abbrev
from eidolon.utils import load_data

#: the sites that show most people in the US; one link can serve several sites
_COMMON_BROKERS = (
    "Spokeo",
    "Whitepages",
    "BeenVerified",
    "TruthFinder",
    "Intelius",
    "Instant Checkmate",
    "US Search",
    "Radaris",
    "FastPeopleSearch",
    "TruePeopleSearch",
)

_REMEDIATION_KEYS = [
    "malware_cleanup",
    "change_passwords",
    "enable_2fa",
    "account_hygiene",
    "credit_freeze",
    "identity_fraud_prevention",
    "sim_swap_hardening",
    "account_reviews",
    "gdpr_removals",
    "ccpa_removals",
    "broker_optouts",
    "monitoring",
    "no_action_available",
]


def _common_optouts() -> list[str]:
    """One item per removal page of the common brokers."""
    names: dict[str, list[str]] = {}
    for broker in cast(list, load_data("bazzell_brokers.json")):
        if broker["name"] in _COMMON_BROKERS:
            names.setdefault(broker["optout_url"], []).append(broker["name"])
    return [f"{', '.join(sites)}: {url}" for url, sites in names.items()]


def _build_deterministic_remediation(state: ScanState) -> dict[str, list[str]]:
    """Build the deterministic remediation dict from findings."""
    rem: dict[str, list[str]] = {k: [] for k in _REMEDIATION_KEYS}

    state_code = state_to_abbrev(state.location_state or "")
    in_us = state_code in _STATE_ABBREVS.values()

    # A new password on an infected computer leaks again, so clean it first
    logs = state.findings_of(InfostealerLog)
    if logs:
        machines = "; ".join(
            f"{log.computer_name or 'unknown name'}, {log.date_compromised[:10]}"
            for log in logs
        )
        rem["malware_cleanup"] = [
            "Malware copied the saved passwords and logins of these computers: "
            f"{machines}. Do not type a new password on them",
            "If you still use one of them, save your files and reinstall the system",
            "From a clean device, change every password that the browser had saved. "
            "Start with your email and your bank",
            "Sign out of all devices in each account. A stolen login works without "
            "a password or 2FA code",
        ]

    # A leaked password is stronger proof than the name of a breach
    clear = {c.source_breach for c in state.findings_of(Credential) if c.password}
    hashed = {c.source_breach for c in state.findings_of(Credential) if c.password_hash}
    if clear:
        rem["change_passwords"].append(
            f"Your password from {', '.join(sorted(clear))} is public in plain text. "
            "Change it on every site where you use it"
        )
    if hashed - clear:
        rem["change_passwords"].append(
            f"Your password from {', '.join(sorted(hashed - clear))} is public as a "
            "hash, which can be cracked. Change it on every site where you use it"
        )
    leaked = {name.lower() for name in clear | hashed}

    # Change passwords - only for breaches with password class
    for f in state.findings or []:
        if isinstance(f, Breach):
            data = f.data_classes
            if f.title.lower() not in leaked and any(
                "password" in d.lower() for d in data
            ):
                year = f.breach_date.year if f.breach_date else ""
                name = f.title or f.payload.get("breach_name", "?")
                suffix = f" ({year})" if year else ""
                rem["change_passwords"].append(f"Change password for {name}{suffix}")

    # Enable 2FA
    probable = _active_accounts(state)
    proven = {
        f.platform
        for f in state.findings_of(Account)
        if f.active or f.confidence == "confirmed"
    }
    active = [p for p in probable if p in proven]
    maybe = [p for p in dict.fromkeys(probable) if p not in proven]
    for a in state.findings_of(Account):
        emails = (a.payload.get("profile") or {}).get("emails")
        if a.platform == "GitHub" and emails and a.confidence != "unverified":
            rem["account_hygiene"].append(
                f"Your GitHub commits show {emails}. Turn on 'Keep my email "
                "addresses private' in the GitHub email settings"
            )
    if maybe:
        rem["account_hygiene"].append(
            f"If these profiles are yours, enable 2FA or delete them: "
            f"{', '.join(maybe)}"
        )
    if active:
        platforms = ", ".join(a.split(":")[0] for a in active)
        rem["enable_2fa"].append(
            "Enable 2FA on active accounts: "
            f"{platforms} (prefer authenticator app over SMS)"
        )

    # Account hygiene
    if active:
        rem["account_hygiene"].append("Review and remove unused linked accounts")

    # Credit freeze
    if _has_address(state) or any(
        isinstance(f, BrokerExposure) for f in state.findings or []
    ):
        rem["credit_freeze"] += [
            "Freeze credit with Equifax, free: https://www.equifax.com/personal/"
            "credit-report-services/credit-freeze/",
            "Freeze credit with Experian, free: "
            "https://www.experian.com/freeze/center.html",
            "Freeze credit with TransUnion, free: "
            "https://www.transunion.com/credit-freeze",
        ]

    # Identity fraud prevention
    if _has_address(state):
        rem["identity_fraud_prevention"].append(
            "An address is public with your name. Read your free credit reports for "
            "accounts that you did not open: https://www.annualcreditreport.com"
        )
        if in_us:
            rem["identity_fraud_prevention"].append(
                "Get a free IRS PIN, so nobody can file a tax return in your name: "
                "https://www.irs.gov/identity-theft-fraud-scams/"
                "get-an-identity-protection-pin"
            )

    # SIM swap hardening
    phones = [f for f in state.findings or [] if isinstance(f, PhoneIntel)]
    if phones or logs:
        rem["sim_swap_hardening"].append("Add SIM PIN / port freeze with carrier")

    # Account reviews
    if active:
        rem["account_reviews"].append("Review active accounts for unauthorized changes")

    # GDPR removals
    if _addresses(state):
        rem["gdpr_removals"].append(
            "Submit GDPR deletion requests for broker-held addresses"
        )

    if area_records(state):
        rem["no_action_available"].append(
            "Public register records stay public by law. For later donations and "
            "licenses, give a PO box as the mailing address"
        )

    # CCPA removals
    if _addresses(state):
        rem["ccpa_removals"].append(
            "Submit CCPA deletion requests for broker-held addresses"
        )

    # Broker opt-outs
    brokers = set()
    for f in state.findings or []:
        if isinstance(f, BrokerExposure):
            brokers.add(f.broker or f.payload.get("broker", "?"))
    if brokers:
        rem["broker_optouts"].append(
            "Opt out from data brokers: "
            f"{', '.join(sorted(brokers)[:5])} (use EasyOptOuts for bulk)"
        )

    elif in_us:
        rem["broker_optouts"] += [
            "This scan has no data broker results, but these sites list many people "
            "in the US. Search for your name on each one and remove your page",
            *_common_optouts(),
        ]
    if in_us:
        rem["broker_optouts"].append(
            "Ask Google to hide results with your address or phone number: "
            "https://myactivity.google.com/results-about-you"
        )
    if state_code == "ca":
        rem["ccpa_removals"].append(
            "California residents: send one deletion request to all registered data "
            "brokers: https://privacy.ca.gov/drop/"
        )

    # Monitoring - always present
    rem["monitoring"].append(
        "Set up breach monitoring alerts for your email, free: "
        "https://haveibeenpwned.com/NotifyMe"
    )
    if not any(c.type == "email" for c in state.classifications):
        rem["monitoring"].append(
            "Scan again with --email. Without an email this scan cannot find leaked "
            "passwords"
        )

    # No action available
    if not any(rem.values()):
        rem["no_action_available"].append(
            "No specific actions required based on current findings"
        )

    # Remove empty keys
    return {k: v for k, v in rem.items() if v}


def _stringify_rem_item(item: object) -> str:
    """Coerce a remediation item the model returned as an object into a string."""
    if isinstance(item, dict):
        if item.get("action"):
            plats = _stringify(item.get("platforms"))
            return f"{item['action']}: {plats}" if plats else str(item["action"])
        service = item.get("service") or item.get("name") or ""
        how = item.get("how_to_remove") or item.get("url") or ""
        if service and how:
            return f"{service}: {how}"
        return service or _stringify(item)
    return _stringify(item)


def _finalize_remediation(
    state: ScanState, llm_rem: dict[str, list[str]]
) -> dict[str, list[str]]:
    """Merge LLM remediation with deterministic remediation (deterministic wins)."""
    det = _build_deterministic_remediation(state)
    # Deterministic takes precedence; LLM fills gaps
    for k in set(list(det.keys()) + list(llm_rem.keys())):
        if k not in det:
            # Coerce LLM items to strings
            det[k] = [
                s
                for s in (_stringify_rem_item(i) for i in (llm_rem.get(k) or []))
                if s.strip()
            ]
    return det
