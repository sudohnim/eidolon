"""Apify - broker profiles via the TruePeopleSearch Contact Finder actor.

Requires APIFY_API_TOKEN + APIFY_ACTOR_ID. The actor needs a name and a place.
"""

from datetime import timedelta
from typing import Any

import structlog
from apify_client import ApifyClient
from apify_client.errors import ApifyApiError

from eidolon import config
from eidolon.core.egress import get_active_policy
from eidolon.sources.base import NotSearched, Tool
from eidolon.sources.broker_profiles import BrokerProfile, BrokerProfilesOutput
from eidolon.sources.inputs import NameInput

MAX_RUN = timedelta(seconds=90)


class Apify(Tool[NameInput, BrokerProfilesOutput]):
    name = "apify"
    requires = ["APIFY_API_TOKEN", "APIFY_ACTOR_ID"]
    output_schema = BrokerProfilesOutput

    def check(self, inp: NameInput) -> None:
        if not (inp.city or inp.us_state or inp.zip_code):
            raise NotSearched("it needs a city, a state or a zip code")

    def _run(
        self, inp: NameInput, log: structlog.stdlib.BoundLogger
    ) -> BrokerProfilesOutput:
        address = ", ".join(
            x for x in (inp.city, inp.us_state.upper(), inp.zip_code) if x
        )
        policy = get_active_policy()
        if policy and policy.proxy:
            raise RuntimeError(
                "the Apify client cannot use the proxy, so it did not run"
            )

        run_input: dict[str, Any] = {
            "searches": [],
            "name": inp.name,
            "address": address,
            "maxConcurrency": 3,
        }
        if config.is_on("APIFY_SEND_SCRAPFLY_KEY"):
            run_input["scrapFlyApiKey"] = config.get("SCRAPFLY_API_KEY")
        client = ApifyClient(config.get("APIFY_API_TOKEN"))
        # ApifyClient.call() returns a pydantic Run object (or None), NOT a dict.
        try:
            run = client.actor(config.get("APIFY_ACTOR_ID")).call(
                run_input=run_input, run_timeout=MAX_RUN, wait_duration=MAX_RUN
            )
        except ApifyApiError as exc:
            if "scrapFlyApiKey is required" not in str(exc):
                raise
            raise RuntimeError(
                "the actor needs your Scrapfly key. APIFY_SEND_SCRAPFLY_KEY=true in "
                ".env gives the key to the author of the actor"
            ) from exc
        if run is None:
            raise RuntimeError("the actor gave no results")
        try:
            items = self._read(client, run)
        finally:
            self._delete(client, run)

        profiles = [
            BrokerProfile(
                broker_name=item.get("source", "Unknown"),
                broker_domain=item.get("domain", ""),
                source="apify",
                profile_url=item.get("profileUrl"),
                data_found=item.get("dataFound", []),
                optout_url=item.get("optoutUrl", ""),
            )
            for item in items
        ]
        log.info("ok", profiles=len(profiles))
        return BrokerProfilesOutput(profiles=profiles)

    def _read(self, client: ApifyClient, run: Any) -> list[dict]:
        if run.status != "SUCCEEDED":
            raise RuntimeError(f"the actor did not finish: {run.status}")
        return list(client.dataset(run.default_dataset_id).iterate_items())

    def _delete(self, client: ApifyClient, run: Any) -> None:
        """The input and the results are about a person: keep none in the account."""
        try:
            if run.status in ("READY", "RUNNING"):
                client.run(run.id).abort()
            client.dataset(run.default_dataset_id).delete()
            client.key_value_store(run.default_key_value_store_id).delete()
            client.request_queue(run.default_request_queue_id).delete()
        except Exception:
            self.incomplete = (
                f"your Apify account still holds the data of the run {run.id}"
            )
