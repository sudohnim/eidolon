"""The request to remove a page from a people-search site.

The pages are no leaks: ``eidolon/core/optout.py`` has the state of each one.
"""

from __future__ import annotations

from eidolon.core.findings import BrokerExposure
from eidolon.core.leaks import AGENT, LeakFix
from eidolon.core.places import state_code
from eidolon.pipeline import paths as search
from eidolon.pipeline.leaks.common import listed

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
        return "The law of California (CCPA) gives you this right"
    if code in _DELETION_STATES:
        return "The law of your state gives you this right"
    if code:
        return "Your state has no such law, but many sites do it when you ask"
    if place:
        return "In the EU, the EEA and the UK, the law (GDPR) gives you this right"
    return "Your rights depend on your place: add it to the next scan"


def deletion_request(place: str, write_to: str) -> str:
    """The email to a site. It has the names of the fields, not their values."""
    code = state_code(place)
    right = ""
    if code == "ca":
        right = "The California Consumer Privacy Act (CCPA) gives me this right.\n"
    elif code in _DELETION_STATES:
        right = "The privacy law of my state gives me this right.\n"
    return (
        f"To: {write_to or '{privacy address of the site}'}\n"
        "Subject: Request to delete my personal data\n\n"
        "Please delete my personal data, and do not sell or share it.\n"
        "My page: {page link}\nMy name: {name}\n"
        f"{right}Please confirm when it is done.\n"
    )


def broker_fix(found: list[BrokerExposure]) -> LeakFix:
    """The change for a path that goes over these pages."""
    sites = listed(dict.fromkeys(b.broker or b.domain for b in found))
    return LeakFix(
        skill="broker-optout",
        title=f"Ask {sites} to remove your page",
        how="The page is in the list of the requests",
        inputs={"site": sites, "form": found[0].opt_out_url},
        done_by=AGENT,
        effort=3,
        days=max(search.optout_days(b.domain) for b in found),
    )
