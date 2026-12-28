"""Leaks from the people-search sites."""

from __future__ import annotations

from collections.abc import Iterator

from eidolon.core.findings import BrokerExposure, Confidence, Severity
from eidolon.core.leaks import AGENT, Leak, LeakFix, Proof
from eidolon.core.places import state_code
from eidolon.core.playbooks import playbook_of
from eidolon.core.state import ScanState
from eidolon.pipeline import paths as search
from eidolon.pipeline.leaks.common import ask, leak_id, listed, make, seen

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


def _broker_fix(state: ScanState, found: list[BrokerExposure]) -> LeakFix:
    place = state.location_state or ""
    sites = listed(dict.fromkeys(b.broker or b.domain for b in found))
    pages = [r.url for b in found for r in b.records if r.url]
    playbook = playbook_of(found[0].domain)
    return LeakFix(
        skill="broker-optout",
        title=f"Ask {sites} to remove your page",
        how="Give only the data that the page already shows, and a separate email "
        "address. The site can keep your data for other buyers, such as the police",
        inputs={
            "site": sites,
            "pages": pages,
            "form": found[0].opt_out_url,
            "playbook": playbook.site if playbook else "",
            "law": deletion_right(place),
            # one request to all registered data brokers
            **(
                {"drop": "https://privacy.ca.gov/drop/"}
                if state_code(place) == "ca"
                else {}
            ),
        },
        done_by=AGENT,
        effort=3,
        days=max(search.optout_days(b.domain) for b in found),
    )


def brokers(state: ScanState) -> Iterator[Leak]:
    # one form can cover several sites
    forms: dict[str, list[BrokerExposure]] = {}
    for b in state.findings_of(BrokerExposure):
        if b.confidence in (Confidence.PROBABLE, Confidence.CONFIRMED):
            forms.setdefault(search.optout_key(b), []).append(b)
            continue
        values = [r.url or next(iter(r.addresses), "") for r in b.records]
        yield ask(
            b.dedup_key,
            [b],
            _sells([b]).replace("about you", "that can be about you"),
            *values,
            severity=Severity.MEDIUM,
            proof=_people_on(b),
        )
    for form, found in forms.items():
        yield make(
            leak_id("optout", form, ""),
            _sells(found),
            _broker_fix(state, found),
            found,
            harm="Anybody can buy this page, and use it to find you",
            is_it_you=found[0].confidence,
            severity=Severity.HIGH,
            proof=[p for b in found for p in _people_on(b)][:5],
        )


def _sells(found: list[BrokerExposure]) -> str:
    sites = dict.fromkeys(b.broker or b.domain for b in found)
    points = dict.fromkeys(p.replace("_", " ") for b in found for p in b.data_points)
    text = f"{listed(sites)} {'sells' if len(sites) == 1 else 'sell'} a page about you"
    return text + f" with your {listed(points)}" * bool(points)


def _people_on(b: BrokerExposure) -> list[Proof]:
    return [
        seen(b, ", ".join(filter(None, [r.name, r.age, *r.addresses[:2]])), r.url)
        for r in b.records[:3]
    ] or [seen(b)]
