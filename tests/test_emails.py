"""Two emails can be one mailbox."""

import pytest

from eidolon.core.emails import mailbox


@pytest.mark.parametrize(
    "other, same",
    [
        ("jane.lopez@gmail.com", True),
        ("JaneLopez+spam@gmail.com ", True),
        ("jane.lopez@googlemail.com", True),
        ("janelopez@yahoo.com", False),
        ("janelopez2@gmail.com", False),
        ("", False),
    ],
)
def test_a_tag_a_dot_or_the_old_name_of_gmail_is_the_same_mailbox(other, same):
    assert (mailbox(other) == mailbox("janelopez@gmail.com")) == same


def test_a_dot_counts_at_another_company():
    assert mailbox("jane.lopez@b.com") != mailbox("janelopez@b.com")
