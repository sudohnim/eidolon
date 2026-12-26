"""The findings give MITRE ATT&CK techniques."""

import pytest

from eidolon.analysis.threat import MitreSignal, _extract_attack_signals, techniques
from eidolon.core.findings import Credential, InfostealerLog
from eidolon.core.state import ScanState


def test_the_log_of_an_infostealer_gives_one_signal_and_three_techniques():
    logs = [
        InfostealerLog(dedup_key=f"stealer:PC{i}", malware_family="RedLine")
        for i in range(2)
    ]
    signals = _extract_attack_signals(ScanState(findings=logs))
    assert [(s.signal, s.evidence) for s in signals] == [("infostealer_log", "RedLine")]
    found = {t.technique_id: t for t in techniques(signals)}
    assert set(found) == {"T1555", "T1539", "T1078"}
    assert {t.severity for t in found.values()} == {"critical"}
    assert found["T1555"].what_it_is and found["T1555"].why_this_finding
    assert found["T1555"].url.startswith("https://attack.mitre.org/")


def test_a_technique_keeps_the_worst_severity_and_all_evidence():
    found = techniques(
        [
            MitreSignal(signal="password_in_breach", evidence="A", severity="high"),
            MitreSignal(signal="password_in_breach", evidence="B", severity="critical"),
            MitreSignal(signal="not_a_real_signal", evidence="C"),
        ]
    )
    assert found and all(t.evidence == ["A", "B"] for t in found)
    assert {t.severity for t in found} == {"critical"}


@pytest.mark.parametrize(
    "secret, signal, severity",
    [
        ({"password": "x"}, "password_in_breach", "critical"),
        ({"password_hash": "x"}, "password_in_breach", "high"),
        ({}, "breach_no_password", "medium"),
    ],
)
def test_only_a_leaked_password_is_a_password_threat(secret, signal, severity):
    record = Credential(dedup_key="c", source_breach="Site", **secret)
    [found] = _extract_attack_signals(ScanState(findings=[record]))
    assert (found.signal, found.severity) == (signal, severity)


def test_no_findings_give_no_signal():
    assert _extract_attack_signals(ScanState()) == []
