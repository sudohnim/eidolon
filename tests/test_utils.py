"""Small helpers."""

import pytest

from eidolon.utils import clean_url


@pytest.mark.parametrize(
    "url",
    [
        "https://okapi.com/jane",
        "https://www.scrapi.io/u/jane",
        "https://github.com/lookup",
        "https://github.com/rapi.d",
    ],
)
def test_a_profile_keeps_its_link(url):
    assert clean_url(f" {url} ") == url


@pytest.mark.parametrize(
    "url",
    [
        "",
        "https://api.site.com/jane",
        "https://site.com/api/v1/jane",
        "https://site.com/users/lookup",
        "https://site.com/users/email_available.json",
        "https://site.com/check?email=jane@b.com",
    ],
)
def test_an_address_for_programs_is_no_link(url):
    assert clean_url(url) == ""
