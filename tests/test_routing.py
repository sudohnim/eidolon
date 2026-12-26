from eidolon.core.registry import broker_scan_input
from eidolon.core.state import ScanState
from eidolon.pipeline.classify import intake_node


def test_location_reaches_the_broker_search():
    raw = "name:Jane Doe\ncity:San Diego\nstate:CA\nzip:92115"
    inp = broker_scan_input(intake_node(ScanState(raw_input=raw)))
    assert (inp.city, inp.state, inp.zip_code) == ("San Diego", "CA", "92115")


def test_each_identifier_has_its_type():
    state = intake_node(ScanState(raw_input="email:a@b.com\nstate:CA\norg:Acme: Inc"))
    found = [(c.type, c.value) for c in state.classifications]
    assert found == [("email", "a@b.com"), ("org", "Acme: Inc")]
