"""A search by name needs a full name."""

from eidolon.sources.base import collect
from eidolon.sources.fec import Fec
from eidolon.sources.inputs import NameInput


def test_one_word_is_no_full_name():
    result = collect(Fec(), NameInput(name="Jane", state="NV"))
    assert result.detail == "not checked - it needs a first and a last name"
