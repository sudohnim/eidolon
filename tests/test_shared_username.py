"""One username can belong to many people: the report must not join them."""

import pytest

from eidolon.analysis.facts import _claim_is_ungrounded
from eidolon.core.findings import Account, Provenance, merge_findings
from eidolon.core.state import InputClassification, ScanState
from eidolon.report.builders import build_report_model
from eidolon.report.pdf_layout import _rich


def _profile(site: str, name: str = "", source: str = "maigret") -> Account:
    return Account(
        dedup_key=f"account:{site}".lower(),
        platform=site,
        url=f"https://{site}.com/octocat".lower(),
        selector="octocat",
        active=False,
        confidence="possible",
        provenance=Provenance(source=source),
        payload={"profile": {"fullname": name}} if name else {},
    )


def _items(*accounts: Account, given: bool = False) -> list[str]:
    typed = (
        [InputClassification(type="username", value="octocat", raw="octocat")]
        if given
        else []
    )
    state = ScanState(
        raw_input="octocat", classifications=typed, findings=list(accounts)
    )
    groups = build_report_model(state).known_groups
    return next(g.items for g in groups if g.title == "Profiles to Check")


def test_two_sources_that_see_one_username_prove_no_owner():
    pair = [_profile("Keybase"), _profile("Keybase", source="username_apis")]
    (merged,) = merge_findings(pair[:1], pair[1:])
    assert merged.confidence == "possible" and len(merged.sources) == 2


def test_the_report_counts_the_different_names():
    same = [_profile("A", "Jane Doe"), _profile("B", "Doe Jane"), _profile("C", "Jane")]
    assert "different names" not in _items(*same)[0]
    items = _items(*same, _profile("D", "Konrad G"), _profile("E", "Vance"), given=True)
    assert items[0].startswith("These profiles show 3 different names")
    assert "--username" not in items[-1]
    assert "--username" in _items(*same)[-1]


@pytest.mark.parametrize(
    "text, wrong",
    [
        ("Your Keybase profile is public.", True),
        ("Your Keybase profile may be public.", False),
        ("A Keybase profile uses this name.", False),
    ],
)
def test_the_summary_does_not_call_a_guess_yours(text, wrong):
    state = ScanState(raw_input="octocat", findings=[_profile("Keybase")])
    assert _claim_is_ungrounded(text, state) is wrong


def test_the_pdf_has_a_font_for_east_asian_text():
    assert _rich("bio 見るだけ") == 'bio <font name="HeiseiKakuGo-W5">見るだけ</font>'
    assert 'name="STSong-Light">你好' in _rich("你好")
    assert 'name="HYSMyeongJo-Medium">안녕' in _rich("안녕 https://a.com/안녕")
    assert "<font" not in _rich("Алексей Nguyễn")
