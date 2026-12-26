"""One list of leaks, each with its proof and its fix."""

from datetime import date, timedelta

import pytest

from eidolon.core.findings import Severity
from eidolon.core.leaks import Leak, LeakFix, in_order


def leak(name, days=None, effort=2, **fields):
    fix = LeakFix(skill="breach-response", title=name, days=days, effort=effort)
    return Leak(id=name, leak=name, fix=fix, **fields)


def test_a_change_gets_a_check_date_only_if_a_scan_can_prove_it():
    today = date.today()
    page = leak("page", days=7).answered("done")
    assert page.check_on == f"{today + timedelta(days=7)}"
    password = leak("password").answered("done")
    assert (password.done_on, password.check_on) == (f"{today}", "")
    again = page.answered("open")
    assert (again.status, again.done_on, again.check_on) == ("open", "", "")
    with pytest.raises(ValueError, match="open, done, accepted"):
        page.answered("closed")


def test_the_critical_leaks_come_first_then_the_easiest():
    leaks = [
        leak("closed", status="closed", severity=Severity.CRITICAL),
        leak("hard", effort=5, severity=Severity.HIGH),
        leak("easy", effort=1, severity=Severity.LOW),
        leak("private", effort=5, paths=["p"]),
        leak("critical", effort=6, severity=Severity.CRITICAL),
        leak("maybe", status="undecided", effort=0),
    ]
    assert [x.id for x in in_order(leaks)] == [
        *("critical", "private", "easy", "hard", "maybe", "closed")
    ]
