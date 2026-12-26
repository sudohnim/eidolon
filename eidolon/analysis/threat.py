"""What an attacker can do with the findings, in the words of MITRE ATT&CK.

``data/attack_map.json`` gives the techniques of each signal.
"""

import logging
from typing import Literal

from pydantic import BaseModel

from eidolon.analysis.facts import (
    _ID_NUMBERS,
    breaches_that_lost,
    is_real,
    password_storage,
    worst_breaches,
)
from eidolon.core.findings import Breach, Credential, InfostealerLog
from eidolon.core.state import MitreTechnique, ScanState
from eidolon.utils import load_data

logger = logging.getLogger(__name__)

Severity = Literal["critical", "high", "medium", "low"]
_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


class MitreSignal(BaseModel):
    #: a key of data/attack_map.json
    signal: str
    #: the finding that gives the signal
    evidence: str
    severity: Severity = "medium"


def techniques(signals: list[MitreSignal]) -> list[MitreTechnique]:
    """Each technique one time, with the evidence of all its signals."""
    known = load_data("attack_map.json")["signals"]
    by_id: dict[str, MitreTechnique] = {}
    for sig in signals:
        for entry in known.get(sig.signal, []):
            technique = by_id.setdefault(
                entry["technique_id"], MitreTechnique(**entry, severity=sig.severity)
            )
            if _RANK[sig.severity] < _RANK[technique.severity]:
                technique.severity = sig.severity
            if sig.evidence not in technique.evidence:
                technique.evidence.append(sig.evidence)
    return sorted(by_id.values(), key=lambda t: _RANK[t.severity])


def _extract_attack_signals(state: ScanState) -> list[MitreSignal]:
    """Map findings to MITRE ATT&CK signals."""
    # the report names the first ones, so the worst breaches come first
    findings = [
        *filter(is_real, worst_breaches(state)),
        *(f for f in state.findings if not isinstance(f, Breach)),
    ]
    lost_ids = {b.dedup_key for b in breaches_that_lost(state, _ID_NUMBERS)}
    signals: list[MitreSignal] = []

    # Deduplicate InfostealerLog by malware family
    seen_families = set()
    for f in findings:
        if isinstance(f, InfostealerLog):
            family = f.malware_family or "unknown"
            if family in seen_families:
                continue
            seen_families.add(family)
            signals.append(
                MitreSignal(
                    signal="infostealer_log",
                    evidence=family,
                    severity="critical",
                )
            )
        elif isinstance(f, Breach):
            # Check if breach has password data
            data = f.data_classes
            has_password = any("password" in d.lower() for d in data)
            name = f.title or f.payload.get("breach_name", "unknown")
            crackable = password_storage(f)[1] in ("in plain text", "easy to crack")
            signals.append(
                MitreSignal(
                    signal=(
                        "password_in_breach" if has_password else "breach_no_password"
                    ),
                    evidence=name,
                    severity=(
                        "medium"
                        if not has_password
                        else "critical" if crackable else "high"
                    ),
                )
            )
            if f.dedup_key in lost_ids:
                signals.append(
                    MitreSignal(
                        signal="id_number_in_breach", evidence=name, severity="high"
                    )
                )
        elif isinstance(f, Credential):
            leaked = f.password or f.password_hash
            signals.append(
                MitreSignal(
                    signal="password_in_breach" if leaked else "breach_no_password",
                    evidence=f.source_breach or "unknown",
                    severity=(
                        "critical" if f.password else "high" if leaked else "medium"
                    ),
                )
            )

    logger.debug("attack_signals: %d", len(signals))
    return signals


def mitre_node(state: ScanState) -> ScanState:
    found = techniques(_extract_attack_signals(state))
    logger.info("mitre: %d techniques", len(found))
    return state.model_copy(update={"mitre_techniques": found})
