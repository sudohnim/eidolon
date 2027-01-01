"""Leaks from the domains of the person, and from web archives."""

from __future__ import annotations

from collections.abc import Iterator

from eidolon.core.findings import Finding, Severity
from eidolon.core.leaks import Leak, LeakFix
from eidolon.core.state import ScanState
from eidolon.pipeline.leaks.common import leak_id, make, seen, some


def whois_fix(f: Finding) -> LeakFix:
    return LeakFix(
        skill="public-record",
        title=f"Turn on WHOIS privacy for {f.title}",
        how="Do it at the registrar. Old copies of the entry stay for sale",
        inputs={
            "domain": f.title,
            "registrar": str(f.payload.get("registrar") or ""),
        },
        days=1,
    )


def domains(state: ScanState) -> Iterator[Leak]:
    for f in state.generic_findings("registered_domain"):
        address = f.payload.get("address")
        proof = [seen(f, f"Whoxy: {f.title}, until {f.payload.get('expiry_date')}")]
        if f.payload.get("active") is False:
            yield make(
                leak_id("expired", f.dedup_key),
                f"The old domain {f.title} ended",
                LeakFix(
                    skill="public-record",
                    title=f"Remove the email addresses of {f.title} from each account",
                    how="Or register the domain again",
                    inputs={"domain": f.title},
                    effort=4,
                ),
                [f],
                harm="Another person can register it, and get the email that people "
                "still send to it",
                proof=proof,
            )
        else:
            shows = f"the address, {address}" if address else "the email address"
            yield make(
                leak_id("whois", f.dedup_key, ""),
                f"The register of domains shows {shows}, for {f.title}",
                whois_fix(f),
                [f],
                harm=(
                    "Anybody can see where the person lives"
                    if address
                    else "Anybody can see who has the domain"
                ),
                severity=Severity.HIGH if address else Severity.LOW,
                proof=proof,
            )


def archives(state: ScanState) -> Iterator[Leak]:
    if pages := state.generic_findings("web_presence"):
        yield make(
            leak_id("archives"),
            f"Common Crawl has copies of {some(f.title for f in pages)}",
            LeakFix(
                skill="search-removal",
                title="Stop new copies of these pages",
                how="The owner of a website can block CCBot in robots.txt. The copies "
                "that exist stay",
                inputs={
                    "pages": [f.title for f in pages],
                    "form": "https://commoncrawl.org/faq",
                },
                effort=4,
            ),
            pages,
            harm="Companies train AI models with these copies, also after the page "
            "is gone",
            severity=Severity.LOW,
            proof=[
                seen(f, f"{f.payload.get('capture_count', 0)} copies of {f.title}")
                for f in pages[:5]
            ],
        )
