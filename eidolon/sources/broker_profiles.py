"""The people that a data broker shows, in one form for each vendor."""

from typing import Literal

from pydantic import BaseModel

from eidolon.core.findings import BrokerRecord


class BrokerProfile(BaseModel):
    broker_name: str
    broker_domain: str
    source: Literal["apify", "scrapfly"]
    profile_url: str | None
    data_found: list[str]
    optout_url: str
    #: the person on the card; None when the vendor gives no details
    record: BrokerRecord | None = None


class BrokerProfilesOutput(BaseModel):
    """A single vendor's profiles."""

    profiles: list[BrokerProfile] = []
