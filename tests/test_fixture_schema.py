"""The invented answer of each source still has the fields of the source.

A source ignores a field that it does not know, so a wrong name gives a result
without this fact. This says nothing about the real answer of the site.
"""

import pytest

from eidolon.sources.registry import REGISTRY
from tests.invented import FIXTURES, load_fixture

# these ask other sources, which have their own files
JOINED = {"public_records"}
TOOLS = [spec.tool() for spec in REGISTRY]


def test_each_source_has_an_invented_answer():
    missing = {
        t.name for t in TOOLS if not (FIXTURES / f"{t.name}_response.json").exists()
    }
    assert missing == JOINED


@pytest.mark.parametrize(
    "tool", [t for t in TOOLS if t.name not in JOINED], ids=lambda t: t.name
)
def test_the_answer_has_the_fields_of_the_source(tool):
    tool.output_schema.model_validate(load_fixture(tool.name))
