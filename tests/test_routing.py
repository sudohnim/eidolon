from eidolon.core.registry import broker_scan_input
from eidolon.core.request import ScanRequest
from eidolon.pipeline.intake import intake


def test_location_reaches_the_broker_search():
    request = ScanRequest(
        name="Jane Doe", city="San Diego", state="CA", zip_code="92115"
    )
    inp = broker_scan_input(intake(request))
    assert (inp.city, inp.state, inp.zip_code) == ("San Diego", "CA", "92115")


def test_each_identifier_has_its_type():
    state = intake(ScanRequest(orgs=["Acme, Inc"], state="CA", email="a@b.com"))
    found = [(c.type, c.value) for c in state.classifications]
    assert found == [("email", "a@b.com"), ("org", "Acme, Inc")]
