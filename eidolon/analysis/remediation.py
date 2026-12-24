"""Deterministic remediation: what-to-do items derived from findings.

The LLM writes narrative only; the remediation checklist is built entirely
from scan state here. Advice from the model is not used.
"""

from __future__ import annotations

import re
from typing import cast

from eidolon.analysis.facts import (
    _ID_NUMBERS,
    _active_accounts,
    _addresses,
    _has_address,
    area_records,
    breaches_that_lost,
    password_storage,
)
from eidolon.core.findings import (
    Account,
    BrokerExposure,
    Credential,
    InfostealerLog,
    PhoneIntel,
)
from eidolon.core.state import ScanState
from eidolon.sources.broker_scan import _STATE_ABBREVS, state_to_abbrev
from eidolon.sources.privacy_url_lookup import deletion_url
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
    "public_registers",
    "identity_fraud_prevention",
    "sim_swap_hardening",
    "gdpr_removals",
    "ccpa_removals",
    "broker_optouts",
    "monitoring",
    "no_action_available",
]


def _register_steps(state: ScanState) -> list[str]:
    """What a person can do about an entry that the law keeps public."""
    records = area_records(state)
    if not records:
        return []
    owned = [
        r.register_name
        for r in records
        if r.address and re.search("propert|landlord", r.register_name, re.I)
    ]
    steps = []
    if owned:
        steps.append(
            "If the entry of a property owner is yours "
            f"({', '.join(dict.fromkeys(owned))}): ask the property tax office of "
            "the county or city to send the tax bill to a PO box. Many registers show "
            "that mailing address. The address of the property stays public. Ask "
            "first if this changes a tax exemption"
        )
    steps.append(
        "Old register entries stay public. For later donations, licenses and permits, "
        "give a PO box or a work address as the mailing address"
    )
    if any(r.address for r in records):
        steps.append(
            "If someone stalks or threatens you, ask your state for an address "
            "confidentiality program. It gives you a substitute address: "
            "https://www.techsafety.org/address-confidentiality-programs"
        )
    return steps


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
            "a password or a code",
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
            f"Your password from {', '.join(sorted(hashed - clear))} is public in a "
            "scrambled form that criminals can often undo. Change it on every site "
            "where you use it"
        )

    # Change passwords - only for breaches with password class
    sites, collections = [], []
    for f in breaches_that_lost(state, "password"):
        year = str(f.breach_date.year) if f.breach_date else ""
        name = f.title or f.payload.get("breach_name", "?")
        if f.payload.get("collection"):
            collections.append(name)
            continue
        facts = ", ".join(filter(None, [year, password_storage(f)[1]]))
        sites.append(f"{name} ({facts})" if facts else name)
    if collections:
        rem["change_passwords"].append(
            f"Your email is in collections of stolen logins from many sites "
            f"({', '.join(collections)}). Change your email password and each "
            "password that you use on more than one site"
        )
    rem["change_passwords"] += [f"Change your password for {s}" for s in sites[:10]]
    if older := [s.split(" (")[0] for s in sites[10:]]:
        rem["change_passwords"].append(
            f"Change the password on {len(older)} more sites, if you still use them: "
            + ", ".join(older)
        )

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
            f"If these accounts are yours, turn on two-step login or delete them: "
            f"{', '.join(maybe)}"
        )
    if active:
        platforms = ", ".join(a.split(":")[0] for a in active)
        rem["enable_2fa"].append(
            f"Turn on two-step login for: {platforms}. An authenticator app is safer "
            "than text messages"
        )

    # Account hygiene
    links = {p: url for p in active if (url := deletion_url(p))}
    rem["account_hygiene"] += [
        f"If you do not use {p}, delete the account: {url}" for p, url in links.items()
    ]
    if others := [p for p in active if p not in links]:
        rem["account_hygiene"].append(
            f"Delete the accounts that you do not use: {', '.join(others)}. "
            "Find the steps for many sites on https://justdeleteme.xyz"
        )
    if active:
        rem["account_hygiene"].append(
            "In the accounts that you keep, open the security settings. Sign out "
            "devices and remove connected apps that you do not know"
        )

    # Credit freeze
    lost_ids = breaches_that_lost(state, _ID_NUMBERS)
    if (
        lost_ids
        or _has_address(state)
        or any(isinstance(f, BrokerExposure) for f in state.findings or [])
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
    if _has_address(state) or lost_ids:
        if in_us:
            rem["identity_fraud_prevention"].append(
                "Get a free IRS PIN, so nobody can file a tax return in your name: "
                "https://www.irs.gov/identity-theft-fraud-scams/"
                "get-an-identity-protection-pin"
            )

    # SIM swap hardening
    phones = [f for f in state.findings or [] if isinstance(f, PhoneIntel)]
    if phones or logs:
        rem["sim_swap_hardening"].append(
            "Ask your phone company for a SIM PIN and a port freeze. Then nobody can "
            "move your number to another phone"
        )

    if state.generic_findings("phone_complaints"):
        rem["sim_swap_hardening"].append(
            "People complain about calls from your number. If you did not make them, "
            "someone fakes it: tell your carrier and https://consumercomplaints.fcc.gov"
        )

    # GDPR removals
    if _addresses(state) and not in_us:
        rem["gdpr_removals"].append(
            "Write to each site that shows your address and ask it to delete your "
            "data. The law (GDPR) gives you this right"
        )

    rem["public_registers"] += _register_steps(state)

    # CCPA removals
    if _addresses(state):
        rem["ccpa_removals"].append(
            "Write to each site that shows your address and ask it to delete your "
            "data. Many states give you this right"
        )

    # Broker opt-outs
    brokers = set()
    for finding in state.findings or []:
        if isinstance(finding, BrokerExposure):
            brokers.add(finding.broker or finding.payload.get("broker", "?"))
    if brokers:
        rem["broker_optouts"].append(
            "These sites have a page about you: "
            f"{', '.join(sorted(brokers)[:5])}. Ask each one to remove it"
        )

    elif in_us:
        rem["broker_optouts"] += [
            "These sites sell the address and phone number of many people in the US. "
            "We have no result from them. Look for your name on each one and ask them "
            "to remove your page",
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
            "Add your email address to the next scan (--email). Without it, we cannot "
            "find leaked passwords"
        )
    if not any(c.type in ("name", "scope", "org") for c in state.classifications):
        rem["monitoring"].append(
            "Add your name and state to the next scan (--name, --state). Without them, "
            "we can miss public records and people-search sites"
        )

    # No action available
    if not any(rem.values()):
        rem["no_action_available"].append(
            "No specific actions required based on current findings"
        )

    # Remove empty keys
    return {k: v for k, v in rem.items() if v}
