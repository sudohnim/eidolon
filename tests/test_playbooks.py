"""The playbooks of the sites, and the format that each one must have."""

import re

import pytest

from eidolon.core.playbooks import read
from eidolon.utils import PROJECT_ROOT

PLAN = (PROJECT_ROOT / "docs/PLAN.md").read_text()
EXAMPLE = PLAN.split("## 19. The playbook")[1].split("```\n")[1]


def test_the_example_of_the_plan_is_correct():
    playbook = read(EXAMPLE)
    assert (playbook.site, playbook.level, playbook.days) == (
        "example.com",
        "confirm",
        7,
    )
    assert playbook.steps.startswith("Never give") and playbook.worked == ""


@pytest.mark.parametrize(
    "field",
    ["site", "name", "level", "harm", "way", "optout", "domains", "goal", "days"]
    # a site that somebody visited has these too
    + ["needs", "checked", "mail_from"],
)
def test_a_missing_field_is_an_error(field):
    without = re.sub(rf"^{field} = .*\n", "", EXAMPLE, flags=re.M)
    assert without != EXAMPLE
    with pytest.raises(ValueError, match=field):
        read(without)


@pytest.mark.parametrize(
    "old, new",
    [
        ('level = "confirm"', 'level = "easy"'),
        ('optout = "https:', 'optout = "http:'),
        ('site = "example.com"', 'site = "https://example.com"'),
        ("days = 7", "days = 0"),
        ("checked = 2026-12-27", 'checked = "last week"'),
        ('"page link", "email"', '"page link", "ID number"'),
        ("records =", "record ="),
    ],
)
def test_a_wrong_field_is_an_error(old, new):
    assert old in EXAMPLE
    with pytest.raises(ValueError):
        read(EXAMPLE.replace(old, new))


def test_a_playbook_without_a_head_is_an_error():
    for text in ("1. Open the site.", "one\n" + EXAMPLE):
        with pytest.raises(ValueError):
            read(text)
