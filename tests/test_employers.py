"""Results that name the same employer belong to one person."""

import pytest

from eidolon.core.findings import Account, Confidence, PersonRecord
from eidolon.core.state import ScanState
from eidolon.pipeline.people import group_results
from eidolon.report import build_report_model


def _record(job: str, confidence="possible", key="r") -> PersonRecord:
    return PersonRecord(
        dedup_key=key,
        register_name="US election donations",
        address=f"{key} Elm St",
        jobs=[job],
        confidence=confidence,
    )


def _account(confidence="unverified", **profile) -> Account:
    return Account(
        dedup_key="a",
        platform="GitHub",
        url="https://github.com/jane",
        confidence=confidence,
        payload={"profile": profile},
    )


def _run(*findings) -> list:
    state = ScanState(raw_input="x", findings=list(findings))
    return group_results(state, "", {})


@pytest.mark.parametrize(
    "record, account, expected",
    [
        ("possible", "unverified", ("possible", "possible")),
        ("confirmed", "unverified", ("confirmed", "probable")),
        ("possible", "confirmed", ("probable", "confirmed")),
        # a namesake far away proves nothing
        ("unverified", "unverified", ("unverified", "unverified")),
    ],
)
def test_the_proof_for_one_counts_for_the_other(record, account, expected):
    found = _run(
        _record("Engineer at Acme Rockets Inc.", record),
        _account(account, bio="I build engines @Acme Rockets"),
    )
    assert tuple(f.confidence for f in found) == expected


@pytest.mark.parametrize(
    "job, bio",
    [
        ("Engineer at Self-Employed", "self employed"),
        ("Engineer at Start Up", "I like start up life"),
        ("Property owner", "property owner"),
        ("Engineer at Acme Rockets", "acme rocketships"),
        ("Engineer at Acme Rockets", "https://acme-rockets.example"),
    ],
)
def test_a_common_or_different_employer_links_nothing(job, bio):
    record, account = _run(_record(job, "confirmed"), _account(bio=bio))
    assert account.confidence == Confidence.UNVERIFIED
    assert "same_as" not in record.payload


def test_two_homes_with_the_same_employer_are_one_person():
    old, new, other = _run(
        _record("Engineer at Acme Rockets", "confirmed", "1"),
        _record("Manager at ACME ROCKETS LLC", "possible", "2"),
        _record("Manager at Fir Bakery", "possible", "3"),
    )
    assert new.confidence == Confidence.PROBABLE
    assert other.confidence == Confidence.POSSIBLE


def test_a_profile_of_another_person_is_not_linked():
    account = _account(bio="Acme Rockets")
    account.payload["other_person"] = "country Peru"
    _, found = _run(_record("Engineer at Acme Rockets", "confirmed"), account)
    assert found.confidence == Confidence.UNVERIFIED


def test_the_report_shows_the_link():
    findings = _run(
        _record("Engineer at Acme Rockets"),
        _account("possible", bio="Engines at Acme Rockets"),
    )
    model = build_report_model(ScanState(raw_input="x", findings=findings))
    text = str([g.items for g in model.known_groups])
    assert "It has the same employer as GitHub." in text
    assert "the same employer as US election donations" in text
