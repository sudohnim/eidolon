from eidolon.core.request import ScanRequest
from eidolon.sources.registry import name_input
from tests.invented import intake


def test_location_reaches_the_broker_search():
    request = ScanRequest(name="Jane Doe", city="San Diego", state="CA", zip="92115")
    inp = name_input(intake(request))
    assert (inp.city, inp.state, inp.zip_code) == ("San Diego", "CA", "92115")
