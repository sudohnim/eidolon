"""The request to remove a page from a people-search site.

The pages are no leaks: ``eidolon/core/optout.py`` has the state of each one.
"""

from __future__ import annotations

from collections.abc import Collection

from eidolon.core.places import state_code
from eidolon.core.playbooks import IN_LETTER

#: one request of a person in California goes to each registered data broker
DROP = "https://privacy.ca.gov/drop/"
#: states whose law gives a right to delete data from any source; not only the
#: data that the person gave
_DELETION_STATES = frozenset(
    "co ct de ky md mn mt ne nh nj or ri tn tx va".split(),
)


def deletion_right(place: str) -> str:
    code = state_code(place)
    if code == "ca":
        return "The law of California (CCPA) gives this right"
    if code in _DELETION_STATES:
        return "The law of the state gives this right"
    if code:
        return "The state has no such law, but many sites do it on request"
    if place:
        return "In the EU, the EEA and the UK, the law (GDPR) gives this right"
    return "The rights depend on the place: add it to the details"


def deletion_request(
    place: str,
    write_to: str,
    helped: bool = False,
    needs: Collection[str] = ("page link", "name"),
) -> str:
    """The email to a site. It has the names of the fields, not their values.
    ``helped`` is for a person for whom somebody acts."""
    my, me = ("their", "them") if helped else ("my", "me")
    agent = "I am {helper name}. I act for this person, with their permission.\n"
    code = state_code(place)
    right = ""
    if code == "ca":
        right = f"The California Consumer Privacy Act (CCPA) gives {me} this right.\n"
    elif code in _DELETION_STATES:
        right = f"The privacy law of {my} state gives {me} this right.\n"
    facts = "".join(
        f"{my.title()} {x.removesuffix(' link')}: {{{x}}}\n"
        for x in IN_LETTER
        if x in needs
    )
    return (
        f"To: {write_to or '{privacy address of the site}'}\n"
        f"Subject: Request to delete {my} personal data\n\n"
        f"{agent * helped}"
        f"Please delete {my} personal data, and do not sell or share it.\n"
        f"{facts}{right}Please confirm when it is done.\n"
    )
