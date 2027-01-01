"""The playbooks of the sites, and the format that each one must have."""

import re
import runpy
from typing import get_args
from urllib.parse import urlsplit
from xml.etree import ElementTree

import pytest

from eidolon import fix
from eidolon.core import playbooks
from eidolon.core.places import STATES
from eidolon.core.playbooks import Playbook, link_problem, playbook_of, read
from eidolon.utils import PROJECT_ROOT

GUIDE = (playbooks.SITES / "README.md").read_text()
EXAMPLE = GUIDE.split("## An example")[1].split("```\n")[1]


def test_the_example_of_the_guide_is_correct():
    playbook = read(EXAMPLE)
    assert (playbook.site, playbook.days) == ("example.com", 7)
    assert playbook.steps.startswith("The site can ask") and playbook.worked == ""


@pytest.mark.parametrize(
    "field",
    ["site", "name", "harm", "way", "optout", "domains", "goal", "days"]
    # a site that somebody visited has these too
    + ["needs", "checked"],
)
def test_a_missing_field_is_an_error(field):
    without = re.sub(rf"^{field} = .*\n", "", EXAMPLE, flags=re.M)
    assert without != EXAMPLE
    with pytest.raises(ValueError, match=field):
        read(without)


@pytest.mark.parametrize(
    "old, new",
    [
        ('person_check = "never"', 'person_check = "often"'),
        ('person_check = "never"', 'level = "auto"'),
        ('optout = "https:', 'optout = "http:'),
        ('site = "example.com"', 'site = "https://example.com"'),
        ("days = 7", "days = 0"),
        ("checked = 2026-12-27", 'checked = "last week"'),
        ('"page link", "email"', '"page link", "ID number"'),
        ("days =", "day ="),
        ("days = 7", "days = 7\neasyoptouts_covered = true"),
    ],
)
def test_a_wrong_field_is_an_error(old, new):
    assert old in EXAMPLE
    with pytest.raises(ValueError):
        read(EXAMPLE.replace(old, new))


def test_a_playbook_without_a_head_is_an_error():
    for text in ("1. Open the site.", "one\n" + EXAMPLE):
        with pytest.raises(ValueError):
            read(text)


@pytest.fixture
def sites(tmp_path, monkeypatch):
    monkeypatch.setattr(playbooks, "SITES", tmp_path)
    playbooks.playbooks.cache_clear()
    yield tmp_path
    playbooks.playbooks.cache_clear()


def test_the_playbook_of_a_site_and_of_its_clones(sites):
    (sites / "example.com.md").write_text(EXAMPLE)
    (sites / "README.md").write_text("For a person")
    for host in ("example.com", "WWW.Example.com", "clone-of-example.com"):
        assert playbook_of(host).site == "example.com"
    for host in ("example.org", "notexample.com", "example.com.evil.org", "com", ""):
        assert playbook_of(host) is None


def test_a_site_has_one_playbook_with_its_name(sites):
    (sites / "other.com.md").write_text(EXAMPLE)
    with pytest.raises(ValueError, match="has the site example.com"):
        playbook_of("example.com")
    other = EXAMPLE.replace('site = "example.com"', 'site = "other.com"')
    (sites / "other.com.md").write_text(other)
    (sites / "example.com.md").write_text(EXAMPLE)
    with pytest.raises(ValueError, match="two playbooks have clone-of-example.com"):
        playbook_of("example.com")


def test_a_site_with_the_form_of_another_site_has_its_steps(sites):
    form, site = sites / "example.com.md", sites / "other.com.md"
    form.write_text(EXAMPLE)
    head = EXAMPLE.partition("\n+++\n")[0].replace("example.com", "other.com")
    other = f'{head}\nsteps_of = "WHO"\n+++\n\nDo the steps of that form.\n'
    site.write_text(other.replace("WHO", "example.com"))
    own, shared = "Do the steps of that form.", read(EXAMPLE).steps
    steps = playbooks.steps_for(playbook_of("other.com"))
    assert steps == {"other.com": own, "example.com": shared}
    assert playbooks.text_of("other.com").endswith(f"{own}\n\n{shared}\n")
    before = playbooks.version("other.com")
    form.write_text(EXAMPLE.replace("Open the search link", "Open the link"))
    playbooks.playbooks.cache_clear()
    assert playbooks.version("other.com") != before
    for wrong in ("nobody.com", "other.com"):
        site.write_text(other.replace("WHO", wrong))
        playbooks.playbooks.cache_clear()
        with pytest.raises(ValueError, match=f"steps_of .*{wrong}"):
            playbook_of("other.com")


FILES = sorted(p for p in playbooks.SITES.glob("*.md") if p.name != "README.md")
#: a search through Google finds the pages of a site that has no search link
SEARCH = "www.google.com"


def wrong_links(playbook):
    """The links that leave the site and its named partners."""
    links = [x.rstrip(".") for x in re.findall(r"\w+://[^\s`)]+", playbook.steps)]
    if urlsplit(playbook.search).hostname != SEARCH:
        links += filter(None, [playbook.search])
    hosts = {x: "." + (urlsplit(x).hostname or "") for x in [playbook.optout, *links]}
    hosts |= {x: "." + x for x in playbook.mail_from}
    known = tuple(f".{x}" for x in playbook.domains)
    wrong = ("http", "ftp", "javascript", "data")
    return [
        x
        for x, host in hosts.items()
        if urlsplit(x).scheme in wrong or not host.endswith(known)
    ]


@pytest.mark.parametrize("file", FILES, ids=lambda f: f.stem)
def test_each_playbook_is_safe(file):
    playbook = read(file.read_text())
    assert playbook.site == file.stem and playbook.site in playbook.domains
    assert wrong_links(playbook) == []
    assert {*playbook.states} <= {*STATES.values()}
    assert "\N{EM DASH}" not in file.read_text()


def test_a_changed_domain_is_found():
    playbook = read(FILES[0].read_text())
    for update in (
        {"optout": f"https://{playbook.site}.evil.test/optout"},
        {"steps": "1. Open https://evil.test/form."},
        {"steps": f"1. Open http://{playbook.site}/form."},
        {"search": "https://evil.test/{quoted}"},
        {"mail_from": ["evil.test"]},
    ):
        assert len(wrong_links(playbook.model_copy(update=update))) == 1


@pytest.mark.parametrize(
    "step, bad",
    [
        ("Send a picture of your ID.", True),
        ("Type the card number.", True),
        ("Give the Social Security number.", True),
        ("Enter your bank account.", True),
        ("Type the password of your email.", True),
        ("Do not stop if the site asks for a passport.", True),
        ("Open the form. Upload your driver's license: stop, or continue.", True),
        ("Open the form. The site can ask for an ID: stop, and ask the user.", False),
        ("Open https://example.com/id/card and paste the link.", False),
    ],
)
def test_a_playbook_that_asks_for_a_forbidden_value_does_not_load(step, bad):
    text = f"{EXAMPLE.rstrip()}\n2. {step}\n"
    if bad:
        with pytest.raises(ValueError, match="forbidden value"):
            read(text)
    else:
        assert step in read(text).steps


def test_the_guide_for_a_person_names_each_field():
    for name in Playbook.model_fields.keys() - {"steps"}:
        assert f"`{name}`" in GUIDE, name
    for word in re.findall(r"\{\w+\}", "".join(f.read_text() for f in FILES)):
        assert f"`{word}`" in GUIDE, word
    for word in get_args(Playbook.model_fields["person_check"].annotation)[:-1]:
        assert f"`{word}`" in GUIDE


@pytest.mark.parametrize(
    "facts, alone",
    [
        ({}, True),
        ({"person_check": "sometimes"}, True),
        # the agent tries the form, and stops if it shows a check
        ({"person_check": ""}, True),
        ({"person_check": "always"}, False),
        ({"broken": "The site gives no answer"}, False),
        ({"checked": ""}, False),
        ({"needs": ["account"]}, False),
        ({"way": "phone"}, False),
        ({"confirm_by": "phone call"}, False),
        ({"confirm_by": "email code"}, False),
        ({"confirm_by": "email link", "link_minutes": None}, False),
        ({"confirm_by": "email link", "link_minutes": 15}, False),
        ({"confirm_by": "email link", "link_minutes": 1440}, True),
    ],
)
def test_the_facts_say_if_a_request_needs_the_user(facts, alone):
    playbook = read(EXAMPLE).model_copy(update={"confirm_by": "page"} | facts)
    assert playbook.alone is alone


def test_the_sites_with_the_shared_form_need_nobody():
    """10 of 11 requests there showed no check for a person."""
    every = [read(file.read_text()) for file in FILES]
    shared = [p for p in every if "peoplefinders.com" in (p.steps_of, p.site)]
    assert len(shared) == 12
    assert all(p.person_check == "sometimes" and p.alone for p in shared)


PC = "suppression.peopleconnect.us"


@pytest.mark.parametrize(
    "url",
    [
        f"https://{PC}/verify?token=abc",
        f"https://{PC}:443/verify?email=jane%40example.com",
        f"https://{PC}/verify?next=https%3A%2F%2F{PC}%2Fcontrol",
        f"https://click.pstmrk.it/3s/{PC}%2Fverify%3Ftoken%3Dabc/x1/y2",
        f"https://{PC}/optout.php?id=1",
        f"https://{PC}/optout/optout.aspx",
    ],
)
def test_a_link_of_the_site_is_allowed(url):
    assert link_problem("peopleconnect.us", url) == ""
    assert link_problem("intelius.com", url) == ""


@pytest.mark.parametrize(
    "url, why",
    [
        ("https://evil.test/verify", "not in the playbook"),
        ("https://peopleconnect.us.evil.test/", "not in the playbook"),
        ("https://evilpeopleconnect.us/", "not in the playbook"),
        (f"http://{PC}/verify", "https"),
        (f"https://{PC}:8443/verify", "https"),
        ("javascript:alert(1)", "https"),
        (f"https://{PC}@evil.test/", "behind a name"),
        (f"https://evil.test\\@{PC}/", "hides its target"),
        (f"https://{PC}/ verify", "hides its target"),
        ("https://p\u0435opleconnect.us/", "hides its target"),
        ("https://[bad/", "not correct"),
        (f"https://{PC}/go?next=https%3A%2F%2Fevil.test%2Fx", "leads to evil.test"),
        (f"https://{PC}/go?next=https%253A%252F%252Fevil.test", "leads to evil.test"),
        (f"https://{PC}/go?next=%2F%2Fevil.test", "leads to evil.test"),
        (f"https://{PC}/go?next=%5C%5Cevil.test", "leads to evil.test"),
        (f"https://{PC}/go?next=https:/evil.test", "leads to evil.test"),
        (f"https://{PC}/go?next=evil.test/x", "leads to evil.test"),
        (f"https://{PC}/go?next=HTTPS://{PC}@evil.test/", "leads to evil.test"),
        ("https://click.pstmrk.it/3s/evil.test%2Fverify/x1", "leads to evil.test"),
        ("https://click.pstmrk.it/3s/click.pstmrk.it%2F3s", "click.pstmrk.it"),
        ("https://click.pstmrk.it/x1/y2", "does not show its target"),
    ],
)
def test_a_link_to_another_domain_is_not_allowed(url, why):
    assert why in link_problem("peopleconnect.us", url)


@pytest.mark.parametrize("site", ["checkpeople.com", "unmask.com"])
def test_a_link_through_the_mail_service_of_amazon(site):
    link = (
        "https://a1.r.us-east-1.awstrack.me/L0/https:%2F%2F{}%2Fopt-out%2Fdob%2Fx1/1/y2"
    )
    assert link_problem(site, link.format(site)) == ""
    assert "leads to evil.test" in link_problem(site, link.format("evil.test"))


def test_a_site_without_a_playbook_has_no_link():
    with pytest.raises(ValueError, match="no playbook"):
        link_problem("evil.test", "https://evil.test/")


def test_a_request_by_email_has_one_receiver_of_the_site():
    form = 'way = "form"'
    with pytest.raises(ValueError, match="needs write_to"):
        read(EXAMPLE.replace(form, 'way = "email"'))
    for address, error in (
        ("privacy@evil.test", "not in its domains"),
        ("a@b.com, c@d.com", "write_to"),
    ):
        text = EXAMPLE.replace(form, f'way = "email"\nwrite_to = "{address}"')
        with pytest.raises(ValueError, match=error):
            read(text)
    good = 'way = "email"\nwrite_to = "privacy@example.com"'
    assert read(EXAMPLE.replace(form, good)).write_to == "privacy@example.com"


def values(text, name):
    entries = ElementTree.fromstring(text).iter()
    return [x.get("value") for x in entries if x.get("name") == name]


def test_the_filters_forward_only_the_mail_of_the_sites(sites, capsys):
    for n in range(80):
        text = EXAMPLE.replace("clone-of-example", f"clone{n}")
        text = text.replace("mail.example.com", f"mail{n}.example.com")
        text = text.replace('site = "example.com"', f'site = "example{n}.com"')
        (sites / f"example{n}.com.md").write_text(text)
    fix.main(["mail-filter", "--to", "me+optouts@example.org"])
    text = capsys.readouterr().out
    groups = values(text, "from")
    assert len(groups) > 1 and max(map(len, groups)) <= 1000
    senders = " OR ".join(groups).split(" OR ")
    assert sorted(senders) == sorted(f"mail{n}.example.com" for n in range(80))
    assert set(values(text, "forwardTo")) == {"me+optouts@example.org"}
    # nothing else happens with the message
    names = {x.get("name") for x in ElementTree.fromstring(text).iter()} - {None}
    assert names == {"from", "forwardTo"}


@pytest.mark.parametrize("to", ["", "me", "a@b.com, c@d.com", "a@b.com'/><x"])
def test_the_filters_need_one_address(to):
    with pytest.raises(SystemExit, match="one email address"):
        fix.main(["mail-filter", "--to", to])


def test_a_change_that_needs_two_people_is_marked():
    script = runpy.run_path(str(PROJECT_ROOT / "bin/playbook-changes.py"))
    risky, old = script["risky"], read(EXAMPLE)
    assert set(script["WATCHED"]) <= set(Playbook.model_fields)
    for field, value in {
        "optout": "https://example.com/new",
        "write_to": "privacy@example.com",
        "domains": ["example.com", "evil.test"],
        "mail_from": ["evil.test"],
        "needs": ["birth date"],
    }.items():
        assert risky(old, old.model_copy(update={field: value})) == [field]
    linked = old.model_copy(update={"steps": f"{old.steps} https://evil.test/"})
    assert risky(old, linked) == ["links in the steps"]
    assert risky(None, old) == ["new playbook"]
    harmless = {"steps": "1. Do it.", "days": 9, "checked": ""}
    assert risky(old, old.model_copy(update=harmless)) == []
