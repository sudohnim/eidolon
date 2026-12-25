"""The assets of a company, and the inventory that each scan continues."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel

AssetKind = Literal["domain", "name", "address"]


class Asset(BaseModel):
    kind: AssetKind
    value: str
    #: "company" = proven, "provider" = shared with strangers, "unclear" = one sign
    owner: Literal["company", "provider", "unclear"] = "unclear"
    #: why the owner is this one
    evidence: list[str] = []
    #: the kind of each sign -> the sign, for a domain without a proof
    signs: dict[str, str] = {}
    #: the domain of a name, or the names that point to an address
    names: list[str] = []
    #: "unknown" = this scan could not check it
    state: Literal["active", "gone", "unknown"] = "active"
    first_seen: datetime | None = None
    last_seen: datetime | None = None


def previous_assets(identifier: str, exclude_run_id: str) -> list[Asset]:
    """The inventory of the last scan of this company, or []."""
    from eidolon.core import repository

    for ref in repository.list_scans():
        if ref.identifier == identifier and ref.scan_id != exclude_run_id:
            data = repository.load_scan_state(ref.scan_id)
            if assets := data.get("assets"):
                return [Asset.model_validate(a) for a in assets]
    return []


def continue_inventory(
    previous: list[Asset], current: list[Asset], unknown: set[str], now: datetime
) -> list[Asset]:
    """``current`` with the dates of ``previous``, then the assets that are absent.

    An absent asset is gone, unless one of its names (or itself) is in ``unknown``.
    """
    before = {(a.kind, a.value): a for a in previous}
    for asset in current:
        prior = before.pop((asset.kind, asset.value), None)
        asset.first_seen = (prior.first_seen if prior else None) or now
        if asset.state == "active":
            asset.last_seen = now
        elif prior:
            asset.last_seen = prior.last_seen
    for asset in before.values():
        unsure = unknown.intersection([asset.value, *asset.names])
        asset.state = "unknown" if unsure else "gone"
    return [*current, *before.values()]


def new_assets(assets: list[Asset]) -> list[Asset]:
    """The assets that only the newest scan saw; [] for the first scan."""
    active = [a for a in assets if a.state == "active"]
    new = [a for a in active if a.first_seen == a.last_seen]
    return [] if len(new) == len(assets) else new
