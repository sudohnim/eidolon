"""The staff domains of a scope file add the leaked data of the people."""

import json
from datetime import date

import httpx
import pytest

from eidolon.core import batch
from eidolon.core.authorization import Authorization
from eidolon.core.findings import StaffLeak
from eidolon.core.scope import Scope
from eidolon.core.state import InputClassification, ScanState
from eidolon.pipeline import staff
from eidolon.sources import staff_leaks
from eidolon.sources.base import run_to_result
from tests.test_company import OWN, scan, text, world  # noqa: F401

AUTH = Authorization(operator="op", reason="test")
LOGINS = {"login": "jane@example.com", "computer_name": "PC", "date_compromised": "1"}
LOGINS["sites"] = ["vpn.example.com", "crm.other.com"]


def scope(*domains):
    return Scope(name="x", expires=date.max, hosts=["10.0.0.5"], staff=list(domains))


@pytest.fixture
def leaks(world, monkeypatch):  # noqa: F811
    """The answers of the two sources, and the people that got a personal scan."""
    world.logins, world.breaches, world.scanned = [LOGINS], {}, []

    def run_batch(targets, authorization):
        world.scanned += [t["email"] for t in targets]
        assert authorization.reason == "test"
        return [
            ScanState(
                raw_input="x",
                run_id="abc123",
                classifications=[
                    InputClassification(type="email", value=t["email"], raw="")
                ],
                analysis_result={
                    "overall_risk_score": 70,
                    "overall_risk_level": "high",
                    "top_risks": ["A password is public"],
                },
            )
            for t in targets
        ]

    world._staff_logins = lambda inp: staff_leaks.StaffLoginsOutput.model_validate(
        {"logins": world.logins}
    )
    world._staff_breaches = lambda inp: staff_leaks.StaffBreachesOutput(
        breaches=world.breaches
    )
    monkeypatch.setattr(staff, "collect", world.collect)
    monkeypatch.setattr(staff, "run_batch", run_batch)
    return world


def test_no_person_is_looked_up_without_the_scope_file(leaks):
    result, _ = scan()
    assert not leaks.scanned and "jane" not in text(result)
    result, _ = scan(scope=scope())
    assert not leaks.scanned and "jane" not in text(result)


def test_a_stolen_login_shows_its_host_and_the_personal_scan(leaks):
    leaks.breaches = {"jane@example.com": ["Adobe"]}
    result, _ = scan(scope=scope("example.com"))
    md = text(result)
    assert leaks.scanned == ["jane@example.com"]
    assert f"for vpn.example.com ({OWN}), crm.other.com" in md
    assert "In 1 breach: Adobe" in md
    assert "Personal scan abc123: risk 70/100 high" in md
    assert "The personal report says: A password is public" in md
    assert result.top_risks[0].startswith("vpn.example.com: malware stole the login of")
    assert not any("crm.other.com" in risk for risk in result.top_risks)


def test_a_domain_that_is_not_proven_is_not_looked_up(leaks):
    result, _ = scan(scope=scope("stranger.org"))
    assert not leaks.scanned and "jane" not in text(result)
    assert any("did not prove that this domain" in s for s in result.skipped_sources)


def test_the_next_scan_tells_the_new_leaks_only(leaks):
    scan(scope=scope("example.com"))
    result, _ = scan(scope=scope("example.com"))
    assert result.alerts == []
    leaks.breaches = {"sam@example.com": ["Adobe"]}
    result, _ = scan(scope=scope("example.com"))
    assert result.alerts == ["New leaked data of the staff: sam@example.com"]


def test_the_worst_leaks_are_scanned_first(leaks, monkeypatch):
    monkeypatch.setattr(staff, "MAX_PEOPLE", 2)
    found = [
        StaffLeak(login="a@example.com", breach="A"),
        StaffLeak(login="b@example.com", breach="A"),
        StaffLeak(login="b@example.com", breach="B"),
        StaffLeak(login="c@example.com"),
        StaffLeak(login="d@home.org"),
        StaffLeak(login="jsmith"),
    ]
    results, scans = staff.scan_people(found, ["example.com"], AUTH)
    assert [s.email for s in scans] == ["c@example.com", "b@example.com"]
    assert "not checked for 1 person - the limit is 2" in str(results)


def test_failed_personal_scans_do_not_stop_the_report(leaks, monkeypatch):
    def fail(targets, authorization):
        raise RuntimeError("no graph")

    monkeypatch.setattr(staff, "run_batch", fail)
    result, _ = scan(scope=scope("example.com"))
    assert "Malware on the computer PC stole the login" in text(result)
    assert any("no graph" in s for s in result.failed_sources)


def test_a_real_batch_gives_one_scan_per_person(leaks, monkeypatch):
    monkeypatch.setattr(staff, "run_batch", batch.run_batch)
    result, _ = scan(scope=scope("example.com"))
    assert "Personal scan " in text(result)


def test_a_staff_entry_must_be_a_domain():
    with pytest.raises(ValueError, match="is not an email domain"):
        scope("jane@example.com")


@pytest.fixture
def answers(monkeypatch):
    monkeypatch.setenv("TEST_MODE", "false")
    monkeypatch.setenv("HUDSONROCK_API_KEY", "key")
    monkeypatch.setenv("HIBP_API_KEY", "key")

    def use(answer):
        transport = httpx.MockTransport(answer)
        monkeypatch.setattr(
            staff_leaks, "client", lambda **kw: httpx.Client(transport=transport)
        )

    return use


def test_hudson_rock_reads_all_pages_and_keeps_no_password(answers):
    def credential(username, kind="employee", url="https://u:p@VPN.example.com/x"):
        return {"username": username, "type": kind, "url": url, "password": "hunter2"}

    pages = {
        None: [credential("Jane@example.com"), credential("x@y.z", "user")],
        "2": [credential("jsmith", url="http://[bad")],
    }

    def answer(request):
        body = json.loads(request.content)
        assert body["domains"] == ["example.com"] and body["types"] == ["employees"]
        page = pages[body.get("cursor")]
        data = [{"computer_name": "PC", "credentials": page}]
        following = None if body.get("cursor") else "2"
        return httpx.Response(200, json={"data": data, "nextCursor": following})

    answers(answer)
    inp = staff_leaks.StaffLoginsInput(domains=["example.com"])
    out = staff_leaks.StaffLogins().run(inp)
    assert [(x.login, x.sites) for x in out.logins] == [
        ("jane@example.com", ["vpn.example.com"]),
        ("jsmith", []),
    ]
    assert "hunter2" not in out.model_dump_json()


@pytest.mark.parametrize(
    "status, people, error",
    [(200, 1, ""), (404, 0, ""), (403, 0, "no proof that you control example.com")],
)
def test_hibp_needs_a_domain_that_the_user_controls(answers, status, people, error):
    answers(lambda request: httpx.Response(status, json={"Jane": ["Adobe"]}))
    inp = staff_leaks.StaffBreachesInput(domain="example.com")
    result = run_to_result(staff_leaks.StaffBreaches(), inp)
    assert error in (result.error or "")
    assert len((result.data or {}).get("breaches", {})) == people
