"""One username can belong to many people: the report must not join them."""

from eidolon.core.findings import Account, Provenance
from eidolon.core.merge import merge_findings


def _profile(site: str, name: str = "", source: str = "maigret") -> Account:
    return Account(
        dedup_key=f"account:{site}".lower(),
        platform=site,
        url=f"https://{site}.com/octocat".lower(),
        selector="octocat",
        active=False,
        confidence="possible",
        provenance=Provenance(source=source),
        payload={"profile": {"fullname": name}} if name else {},
    )


def test_two_sources_that_see_one_username_prove_no_owner():
    pair = [_profile("Keybase"), _profile("Keybase", source="username_apis")]
    (merged,) = merge_findings(pair[:1], pair[1:])
    assert merged.confidence == "possible" and len(merged.sources) == 2
