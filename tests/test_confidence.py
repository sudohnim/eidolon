"""Confidence model + pivot lineage.

Confidence answers the identity question ("is this fact tied to THIS target?"),
kept separate from severity ("how bad if true"). It is what lets the report and
the risk score treat a password-reset-confirmed account differently from a bare
username claim, without per-source hacks.
"""

import os
from datetime import datetime, timezone
from itertools import permutations

import pytest

os.environ.setdefault("TEST_MODE", "true")

from eidolon.analysis.facts import _state_risk_floor  # noqa: E402
from eidolon.core.findings import (  # noqa: E402
    Account,
    Breach,
    Confidence,
    Provenance,
    Severity,
    confidence_rank,
)
from eidolon.core.merge import merge_findings  # noqa: E402
from eidolon.core.request import ScanRequest
from eidolon.core.state import AnalysisResult, ScanState, Selector  # noqa: E402
from eidolon.pipeline.collect import _apply_selector_confidence
from eidolon.pipeline.intake import intake
from eidolon.sources.inputs import EmailInput  # noqa: E402


def _prov(source: str) -> Provenance:
    return Provenance(
        source=source, retrieved_at=datetime.now(timezone.utc), status="ok"
    )


def _account(platform: str, conf: Confidence, source: str, active: bool = False):
    return Account(
        dedup_key=f"account:{platform}",
        title=platform,
        severity=Severity.MEDIUM,
        confidence=conf,
        provenance=_prov(source),
        platform=platform,
        active=active,
    )


class TestConfidenceRank:
    def test_accepts_enum_and_raw_value(self):
        # str(Confidence.POSSIBLE) is "Confidence.POSSIBLE" on a str-Enum - the
        # rank lookup must go through .value or everything silently ranks 0
        assert confidence_rank(Confidence.POSSIBLE) == 1
        assert confidence_rank("possible") == 1
        assert confidence_rank(Confidence.CONFIRMED) > confidence_rank(
            Confidence.UNVERIFIED
        )

    def test_unknown_value_is_lowest(self):
        assert confidence_rank("nonsense") == 0


class TestScoringGate:
    def test_unverified_findings_never_move_the_score(self):
        """A bare username claim (maigret) must not inflate the number."""
        unverified = ScanState(
            findings=[
                _account(f"plat{i}", Confidence.UNVERIFIED, "maigret")
                for i in range(30)
            ],
        )
        assert _state_risk_floor(unverified) == 0

    def test_confirmed_accounts_do_score(self):
        confirmed = ScanState(
            findings=[
                _account(f"plat{i}", Confidence.CONFIRMED, "holehe", active=True)
                for i in range(5)
            ],
        )
        assert _state_risk_floor(confirmed) == 10  # 5 x +2

    def test_unverified_cannot_dilute_confirmed(self):
        mixed = ScanState(
            findings=[
                _account("a", Confidence.CONFIRMED, "holehe", active=True),
                *[
                    _account(f"n{i}", Confidence.UNVERIFIED, "maigret")
                    for i in range(40)
                ],
            ],
        )
        assert _state_risk_floor(mixed) == 2  # only the confirmed one counts


class TestCorroboration:
    @pytest.mark.parametrize(
        "source, level",
        # XposedOrNot and HIBP list the same breaches
        [("paste", Confidence.PROBABLE), ("xposedornot", Confidence.POSSIBLE)],
    )
    def test_two_origins_upgrade_possible_to_probable(self, source, level):
        a = Breach(
            dedup_key="breach:X",
            title="X",
            confidence=Confidence.POSSIBLE,
            provenance=_prov("hibp"),
        )
        b = Breach(
            dedup_key="breach:X",
            title="X",
            confidence=Confidence.POSSIBLE,
            provenance=_prov(source),
        )
        merged = merge_findings([a], [b])[0]
        assert merged.confidence == level
        assert set(merged.sources) == {"hibp", source}

    def test_confirmation_is_never_invented(self):
        """Corroboration upgrades POSSIBLE, but never fabricates CONFIRMED."""
        a = _account("gh", Confidence.UNVERIFIED, "maigret")
        b = _account("gh", Confidence.UNVERIFIED, "someother")
        assert merge_findings([a], [b])[0].confidence == Confidence.UNVERIFIED

    def test_an_email_does_not_own_the_profile_with_its_name(self):
        """jane@b.com on a site is not proof that the profile "jane" is hers."""
        proved = _account("gh", Confidence.CONFIRMED, "holehe", active=True)
        guess = _account("gh", Confidence.UNVERIFIED, "maigret")
        proved.selector, guess.selector = "jane@b.com", "Jane"
        guess.url = "https://gh.com/jane"
        for pair in ([proved, guess], [guess, proved]):
            merged = merge_findings(pair[:1], pair[1:])
            merged = merge_findings(merged, [guess])
            assert {(f.dedup_key, f.confidence, f.url) for f in merged} == {
                ("account:gh", Confidence.CONFIRMED, ""),
                ("account:gh:jane", Confidence.UNVERIFIED, "https://gh.com/jane"),
            }
        # the same link through both identifiers is one account, in any order
        linked = _account("gh", Confidence.CONFIRMED, "github", active=True)
        linked.selector, linked.url = "jane@b.com", "http://www.gh.com/jane/"
        for order in permutations([proved, guess, linked]):
            merged = []
            for f in order:
                merged = merge_findings(merged, [f])
            assert [(f.dedup_key, bool(f.url)) for f in merged] == [
                ("account:gh", True)
            ]

    def test_higher_confidence_wins_the_merge(self):
        claim = _account("gh", Confidence.UNVERIFIED, "maigret")
        proved = _account("gh", Confidence.CONFIRMED, "holehe", active=True)
        # order-independent: the confirmed representation always survives
        assert merge_findings([claim], [proved])[0].confidence == Confidence.CONFIRMED
        assert merge_findings([proved], [claim])[0].confidence == Confidence.CONFIRMED


class TestLineage:
    def test_collect_stamps_selector_and_source(self):
        from eidolon.sources.base import collect
        from eidolon.sources.xposedornot import XposedOrNot

        sr = collect(XposedOrNot(), EmailInput(email="target@example.com"))
        assert sr.findings, "fixture should yield findings"
        for f in sr.findings:
            assert f.selector == "target@example.com"  # how we got here
            assert "xposedornot" in f.sources  # who asserted it


class TestSelectorEntityResolution:
    """A finding is never more confident than the selector that produced it."""

    def test_derived_selector_caps_its_findings(self):
        state = ScanState(
            selectors=[
                Selector(
                    kind="email",
                    value="a@b.com",
                    origin="input",
                    confidence=Confidence.CONFIRMED,
                )
            ],
        )
        # a source reports CONFIRMED, but it searched a guessed handle
        via_guess = _account("gh", Confidence.CONFIRMED, "somesrc")
        via_guess.selector = "a"  # derived from the email local-part
        via_input = _account("hib", Confidence.CONFIRMED, "hibp")
        via_input.selector = "a@b.com"

        findings, derived = _apply_selector_confidence(state, [via_guess, via_input])
        assert findings[0].confidence == Confidence.UNVERIFIED  # capped by selector
        assert findings[1].confidence == Confidence.CONFIRMED  # input selector intact
        assert [d.value for d in derived] == ["a"]
        assert derived[0].origin == "derived"
        assert derived[0].derived_from == "a@b.com"

    @pytest.mark.parametrize(
        "found, origin",
        [
            ("hann", ""),
            ("Johanna.Kim", "johanna.kim@example.com"),
            ("johannakim", "Johanna Kim"),
        ],
    )
    def test_a_username_names_its_real_origin(self, found, origin):
        state = ScanState(
            selectors=[
                Selector(kind="email", value="johanna.kim@example.com"),
                Selector(kind="name", value="Johanna Kim"),
            ]
        )
        finding = Account(dedup_key="a", platform="X", selector=found)
        _, [sel] = _apply_selector_confidence(state, [finding])
        assert sel.derived_from == origin

    def test_input_selectors_are_confirmed_at_intake(self):
        out = intake(ScanRequest(email="a@b.com"))
        assert [s.origin for s in out.selectors] == ["input"]
        assert out.selectors[0].confidence == Confidence.CONFIRMED


@pytest.mark.parametrize(
    "profile, expected",
    [
        ({"fullname": "Jane Doe"}, Confidence.PROBABLE),
        ({"email": "jane@b.com"}, Confidence.CONFIRMED),
        ({"email": "mary-jane@b.com"}, Confidence.UNVERIFIED),
        ({"fullname": "Jane Doering"}, Confidence.UNVERIFIED),
    ],
)
def test_a_profile_that_shows_the_target_beats_the_username_cap(profile, expected):
    from eidolon.pipeline.collect import _apply_selector_confidence
    from eidolon.sources.maigret import Maigret, MaigretOutput, MaigretProfile

    state = intake(ScanRequest(email="jane@b.com", name="Jane Doe"))
    hit = MaigretProfile(platform="GitHub", url="https://x", profile=profile)
    [found] = Maigret().to_findings(MaigretOutput(profiles_found=[hit]))
    found.selector = "jane"
    assert _apply_selector_confidence(state, [found])[0][0].confidence == expected


class TestScoreReasons:
    def _state(self, **finding):
        from eidolon.core.findings import PersonRecord

        record = PersonRecord(dedup_key="r", address="1 Oak St, Reno, NV", **finding)
        maybe = _account("x", Confidence.POSSIBLE, "maigret")
        return ScanState(findings=[record, maybe])

    def test_a_confirmed_home_address_scores_more_than_a_possible_one(self):
        possible = self._state(confidence=Confidence.POSSIBLE)
        confirmed = self._state(confidence=Confidence.CONFIRMED)
        assert _state_risk_floor(possible) == 11
        assert _state_risk_floor(confirmed) == 21

    def test_the_report_gives_the_reasons_for_the_score(self):
        from eidolon.report.builders import build_report_model

        state = self._state(confidence=Confidence.CONFIRMED)
        for score, basis in (
            (
                21,
                "your confirmed home address is public (+20), "
                "1 account that may be yours (+1)",
            ),
            (75, ""),  # another formula made this score
        ):
            scored = state.model_copy(
                update={"analysis_result": AnalysisResult(overall_risk_score=score)}
            )
            assert build_report_model(scored).header.score_basis == basis


class TestOtherPerson:
    """A guessed username also finds the profiles of other people."""

    def _groups(self, target=None, **profile):
        from eidolon.pipeline.collect import _apply_selector_confidence
        from eidolon.report.builders import _candidate_groups

        target = target or {"city": "Queens", "state": "NY"}
        state = intake(ScanRequest(name="Jane Doe", **target))
        account = _account("site", Confidence.UNVERIFIED, "maigret")
        account.selector, account.payload = "janedoe", {"profile": profile}
        found, _ = _apply_selector_confidence(state, [account])
        groups = _candidate_groups(state.model_copy(update={"findings": found}))
        return [g.title for g in groups], found[0].confidence.value

    def test_another_country_or_last_name_is_a_sign(self):
        other = (["Probably Other People"], "unverified")
        assert self._groups(fullname="Jane Doe", country="Peru") == other
        assert self._groups(fullname="JaneDoe Smith") == other

    def test_a_name_or_place_that_can_be_the_target_is_not_a_sign(self):
        check = ["Accounts With This Username"]
        for name in ("Janie Doe", "Doe Jane", "Jane D", "Cool Gamer"):
            assert self._groups(fullname=name, country="United States")[0] == check
        no_place = {"phone": "+12125550100"}
        found = self._groups(no_place, fullname="Jane Doe", country="Peru")
        assert found[0] == check

    def test_a_proven_profile_stays_with_the_target(self):
        target = {"email": "jane@example.com", "state": "NY"}
        profile = {"country": "Peru", "email": "jane@example.com"}
        assert self._groups(target, **profile) == ([], "confirmed")

    def test_a_name_that_repeats_the_username_is_no_clue(self):
        from eidolon.report.builders import _clues

        account = _account("site", Confidence.UNVERIFIED, "maigret")
        account.selector = "janedoe"
        account.payload = {"profile": {"fullname": "JaneDoe"}}
        assert _clues(account) == ""


def test_a_better_result_without_a_link_takes_the_link_of_the_other():
    sure = _account("GitHub", Confidence.CONFIRMED, "holehe")
    guess = _account("GitHub", Confidence.POSSIBLE, "maigret")
    guess.url = "https://github.com/jane"
    for pair in permutations([sure, guess]):
        (merged,) = merge_findings([pair[0]], [pair[1]])
        assert (merged.url, merged.confidence) == (guess.url, "confirmed")


def test_a_source_that_finds_nothing_is_still_listed():
    from eidolon.core.state import SourceResult
    from eidolon.report.builders import build_report_model

    result = SourceResult(name="public_records", status="ok")
    state = ScanState(results={"public_records": result})
    coverage = build_report_model(state).coverage
    assert coverage and [r.summary for r in coverage.rows] == ["nothing found"]
