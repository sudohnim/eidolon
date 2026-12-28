"""The playbooks of the sites, and the format that each one must have."""

import re

import pytest

from eidolon.core import playbooks
from eidolon.core.playbooks import playbook_of, read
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
        ("days = 7", "days = 7\neasyoptouts_covered = true"),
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


@pytest.fixture
def sites(tmp_path, monkeypatch):
    monkeypatch.setattr(playbooks, "SITES", tmp_path)
    playbooks.playbooks.cache_clear()
    yield tmp_path
    playbooks.playbooks.cache_clear()


def test_the_playbook_of_a_site_and_of_its_clones(sites):
    (sites / "example.com.md").write_text(EXAMPLE)
    (sites / "README.md").write_text("For a person")
    for host in ("example.com", "WWW.Example.com", "clone-of-example.com"):
        assert playbook_of(host).site == "example.com"
    for host in ("example.org", "notexample.com", "example.com.evil.org", "com", ""):
        assert playbook_of(host) is None


def test_a_site_has_one_playbook_with_its_name(sites):
    (sites / "other.com.md").write_text(EXAMPLE)
    with pytest.raises(ValueError, match="has the site example.com"):
        playbook_of("example.com")
    other = EXAMPLE.replace('site = "example.com"', 'site = "other.com"')
    (sites / "other.com.md").write_text(other)
    (sites / "example.com.md").write_text(EXAMPLE)
    with pytest.raises(ValueError, match="two playbooks have clone-of-example.com"):
        playbook_of("example.com")
