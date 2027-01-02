"""The companies that show no page, so that a person can only write to them."""

from importlib.util import module_from_spec, spec_from_file_location

from eidolon.core.playbooks import playbook_of
from eidolon.utils import PROJECT_ROOT, load_data

_spec = spec_from_file_location("companies", PROJECT_ROOT / "bin/companies.py")
script = module_from_spec(_spec)
_spec.loader.exec_module(script)

HEAD = (
    "Data broker name:,Data broker primary website:,"
    "Data broker primary contact email address:\n"
)


def test_the_script_keeps_a_company_that_a_person_can_write_to():
    rows = [
        "Acme,https://www.Acme.example/a,Privacy@acme.example",
        "Acme again,acme.example,other@acme.example",
        "No address,none.example,-",
        "Has a playbook,https://www.spokeo.com,privacy@spokeo.com",
    ]
    assert script.companies(HEAD + "\n".join(rows)) == [
        {"name": "Acme", "domain": "acme.example", "email": "privacy@acme.example"}
    ]


def test_each_company_has_an_address_and_no_playbook():
    table = load_data("companies.json")
    assert table["source"] == script.REGISTER and table["day"]
    assert len(table["companies"]) > 500
    for one in table["companies"]:
        assert one["name"] and "@" in one["email"]
        assert not playbook_of(one["domain"]), one["domain"]
