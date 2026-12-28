"""The leaks of a person, from the results of a scan.

One leak for each page, password and record, and one for each group of small
results. A link to a form comes only from the data files.
"""

from __future__ import annotations

from collections.abc import Mapping

from eidolon.core.leaks import Leak
from eidolon.core.state import ScanState
from eidolon.pipeline.leaks.breaches import other_breaches, passwords, stolen_logins
from eidolon.pipeline.leaks.brokers import brokers
from eidolon.pipeline.leaks.domains import archives, domains
from eidolon.pipeline.leaks.profiles import accounts, google
from eidolon.pipeline.leaks.records import phone_and_keys, records

#: the kinds of results that give no leak, and why
NO_LEAK = {
    "footprint_element": "the page that shows it gives the leak, except a PGP key",
    "phone_intel": "it says what type of number you gave, not who has it",
}
#: what makes the leaks. A new type of leak has its place here
_MAKERS = (
    *(stolen_logins, passwords, other_breaches, google),
    *(brokers, records, phone_and_keys, domains, archives),
)


def leaks_of(state: ScanState, opens: Mapping[str, int] | None = None) -> list[Leak]:
    """The leaks that the results show, without the private facts of the user.
    ``opens`` has the number of new paths, if the user says that a page is theirs."""
    own = list(accounts(state, opens or {}))
    return own + [leak for maker in _MAKERS for leak in maker(state)]
