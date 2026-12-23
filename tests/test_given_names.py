"""A register has the full first name, and a person often gives the short one."""

import pytest

from eidolon.sources.fec import _same_person
from eidolon.sources.ny_corporations import same_person
from eidolon.sources.state_registers import REGISTERS, _is_person, _where
from eidolon.utils import given_names

NY = REGISTERS["ny"]


def test_short_and_long_forms():
    assert given_names("Mike")[:2] == ["mike", "michael"]
    assert {"christopher", "christine"} <= set(given_names("chris"))
    # one step only: Ted is Edward or Theodore, but Edward is not Theodore
    assert "theodore" not in given_names("Edward")
    assert given_names("Minh") == ["minh"]


@pytest.mark.parametrize("listed", ["MICHAEL J SMITH", "Mike Smith"])
def test_the_long_form_is_the_same_person(listed):
    assert same_person("Mike Smith", listed)
    assert not same_person("Mark Smith", listed)
    assert _is_person(NY[0], listed, "mike", "smith")


def test_registers_ask_for_each_form():
    assert _same_person(["mike", "smith"], "SMITH, MICHAEL")
    assert not _same_person(["mike", "smith"], "SMITH, MILES")
    two_columns = _where(NY[0], "ed", "smith")
    assert "like 'ED%'" in two_columns and "like 'EDWARD %'" in two_columns
    assert two_columns.endswith("= 'SMITH'")
    assert "like 'SMITH, EDWARD %'" in _where(NY[1], "ed", "smith")
