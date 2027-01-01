"""A username search needs a username of the person."""

import pytest

from eidolon.core.request import ScanRequest
from eidolon.pipeline.intake import intake
from eidolon.sources.registry import REGISTRY

WHO = {"email": "jane.doe@b.com", "name": "Jane Doe", "state": "NY"}


@pytest.mark.parametrize(
    "given, searched",
    [({}, set()), ({"username": "jdoe90"}, {"jdoe90"})],
)
def test_only_a_given_username_is_searched(given, searched):
    state = intake(ScanRequest(**WHO, **given))
    inputs = [spec.input_for(state) for spec in REGISTRY]
    assert {x.username for x in inputs if getattr(x, "username", "")} == searched
