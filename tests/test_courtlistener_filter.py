"""CourtListener precision: name-only full-text matches (e.g. an unrelated case
where the name appears as an attorney) are dropped; only cases whose *case name*
contains all the target's name tokens survive (still unverified - namesakes pass).
"""

import os

os.environ.setdefault("TEST_MODE", "true")

from eidolon.sources.courtlistener import (  # noqa: E402
    _name_in_case,
    federal_courts,
)


def test_drops_non_party_fulltext_match():
    # the real dogfood case: name not in the case name → dropped
    assert _name_in_case("Minh Mai", "Audet v. Garza") is False


def test_keeps_case_name_containing_all_tokens():
    assert _name_in_case("Minh Mai", "CHI MINH MAI") is True  # namesake still passes
    assert _name_in_case("Minh Mai", "Doe v. Minh Mai") is True


def test_requires_all_tokens_not_just_one():
    assert _name_in_case("Minh Mai", "John Mai v. State") is False  # only surname
    assert _name_in_case("Minh Mai", "Minh Nguyen v. Corp") is False  # only given


def test_empty_or_single_char_tokens():
    assert _name_in_case("", "Anything") is False


def test_the_name_is_in_one_party_as_full_words():
    assert _name_in_case("Ann Lee", "Hannah Leeds v. Acme") is False
    assert _name_in_case("Ann Lee", "Ann Smith v. Bob Lee") is False
    assert _name_in_case("Ann Lee", "Acme v. Ann B. Lee") is True


def test_a_state_becomes_its_federal_courts():
    # "ny" is the state's own Court of Appeals, which has no federal cases
    assert federal_courts("ny").split()[:4] == ["nynd", "nynb", "nysd", "nysb"]
    assert federal_courts("nj") == "njd njb"
    assert federal_courts("ne") == "ned nebraskab"
