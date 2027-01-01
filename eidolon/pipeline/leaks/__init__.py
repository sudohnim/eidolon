"""The leaks of a person, from the results of a scan.

One leak for each page, password and record, and one for each group of small
results. A link to a form comes only from the data files.
"""

from __future__ import annotations

from eidolon.core.leaks import Leak
from eidolon.core.state import ScanState
from eidolon.pipeline.leaks.breaches import other_breaches, passwords, stolen_logins
from eidolon.pipeline.leaks.domains import archives, domains
from eidolon.pipeline.leaks.profiles import accounts
from eidolon.pipeline.leaks.records import phone_and_keys, records

#: the kinds of results that give no leak, and why
NO_LEAK = {
    "broker_exposure": "the list of the requests has each page of these sites",
    "footprint_element": "the page that shows it gives the leak, except a PGP key",
}
#: what makes the leaks. A new type of leak has its place here
_MAKERS = (
    *(accounts, stolen_logins, passwords, other_breaches),
    *(records, phone_and_keys, domains, archives),
)


def leaks_of(state: ScanState) -> list[Leak]:
    """The leaks that the results show."""
    return [leak for maker in _MAKERS for leak in maker(state)]
