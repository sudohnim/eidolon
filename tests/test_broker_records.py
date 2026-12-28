"""The page of a broker keeps the person's details, and namesakes stay apart."""

import pytest

from eidolon.analysis.facts import _addresses
from eidolon.core.findings import BrokerExposure, BrokerRecord
from eidolon.core.state import ScanState
from eidolon.sources.base import collect
from eidolon.sources.inputs import NameInput
from eidolon.sources.public_records import PublicRecords

JANE = BrokerRecord(name="Jane Q Doe", age="34", addresses=["12 Oak St, Reno, NV"])
NAMESAKE = BrokerRecord(name="Jane Doe", age="71", addresses=["9 Elm St, Reno, NV"])


@pytest.mark.parametrize(
    "records, shown", [([JANE], JANE.addresses), ([JANE, NAMESAKE], [])]
)
def test_two_namesakes_give_no_address_fact(records, shown):
    broker = BrokerExposure(dedup_key="broker:a.test", title="A", records=records)
    assert _addresses(ScanState(findings=[broker])) == shown


def test_one_word_is_no_full_name():
    result = collect(PublicRecords(), NameInput(name="Jane", state="NV"))
    assert result.detail == "not checked - it needs a first and a last name"
