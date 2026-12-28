"""The scope file is the only thing that decides which hosts a scan looks at."""

import re
import socket
import tomllib
from datetime import date, timedelta
from pathlib import Path

import pytest

from eidolon.core.scope import Scope

DNS = {"www.example.com": ["93.184.216.34"], "shop.example.com": ["8.8.8.2"]}


@pytest.fixture(autouse=True)
def fake_dns(monkeypatch):
    def getaddrinfo(name, *args, **kwargs):
        if name not in DNS:
            raise socket.gaierror("unknown host")
        return [(None, None, None, "", (ip, 0)) for ip in DNS[name]]

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)


@pytest.fixture
def load(tmp_path):
    def _load(body: str, expires: date = date.today()) -> Scope:
        path = tmp_path / "scope.toml"
        path.write_text(f'name = "Example"\nexpires = {expires}\n{body}')
        return Scope.load(path)

    return _load


def test_targets_are_the_hosts_minus_the_exclusions(load):
    scope = load(
        'hosts = ["WWW.example.com", "8.8.8.0/30", "gone.example.com"]\n'
        'exclude = ["8.8.8.1", "shop.example.com"]'
    )
    targets, unresolved = scope.targets()
    assert targets == {
        "93.184.216.34": ["www.example.com"],
        "8.8.8.0": [],
        "8.8.8.3": [],
    }
    assert unresolved == ["gone.example.com"]


def test_a_name_is_used_only_when_all_its_addresses_are_targets(load, monkeypatch):
    scope = load('hosts = ["www.example.com"]')
    targets, _ = scope.targets()
    assert scope.permits("www.example.com", targets)
    monkeypatch.setitem(DNS, "www.example.com", ["93.184.216.34", "8.8.8.1"])
    assert not scope.permits("www.example.com", targets)
    assert not scope.permits("gone.example.com", targets)


@pytest.mark.parametrize(
    "body, message",
    [
        ("hosts = []", "at least 1 item"),
        ('hosts = ["10.0.0.0/8"]', "the limit is 256"),
        ('hosts = ["8.8.8.5/28"]', "has host bits set"),
        ('hosts = ["*.example.com"]', "does not appear to be"),
        ('hosts = ["https://example.com"]', "does not appear to be"),
        ('hosts = ["8.8.8.8"]\nexcludes = ["8.8.4.4"]', "excludes"),
        ("hosts = [", "Invalid value"),
    ],
)
def test_a_bad_scope_is_refused(load, body, message):
    with pytest.raises(ValueError, match=message):
        load(body)


def test_an_expired_scope_is_refused(load):
    with pytest.raises(ValueError, match="expired"):
        load('hosts = ["8.8.8.8"]', expires=date.today() - timedelta(days=1))


def test_an_exclusion_that_cannot_resolve_stops_the_scan(load):
    scope = load('hosts = ["8.8.8.8"]\nexclude = ["gone.example.com"]')
    with pytest.raises(ValueError, match="cannot resolve"):
        scope.targets()


def test_a_host_name_does_not_leak_past_the_proxy(load, monkeypatch):
    monkeypatch.setenv("EIDOLON_PROXY", "http://127.0.0.1:9")
    with pytest.raises(ValueError, match="DNS does not use the proxy"):
        load('hosts = ["www.example.com"]').targets()


def test_the_example_file_shows_every_field():
    example = Path(__file__).resolve().parents[1] / "scope.example.toml"
    text = example.read_text()
    assert all(field in text for field in Scope.model_fields)


def test_a_forged_source_ip_needs_nmap_and_a_valid_address(load):
    scope = load(
        'hosts = ["www.example.com"]\nactive = ["nmap"]\nspoof_ip = "203.0.113.9"'
    )
    assert scope.spoof_ip == "203.0.113.9"
    with pytest.raises(ValueError, match="needs nmap"):
        load('hosts = ["www.example.com"]\nspoof_ip = "203.0.113.9"')
    with pytest.raises(ValueError, match="not an IP"):
        load('hosts = ["www.example.com"]\nactive = ["nmap"]\nspoof_ip = "nope"')


def test_the_example_has_each_option():
    text = (Path(__file__).parents[1] / "scope.example.toml").read_text()
    text = re.sub(r"^# (?=\w+ = )", "", text, flags=re.M)
    example = tomllib.loads(text)
    assert set(example) == set(Scope.model_fields)
    later = date.today() + timedelta(days=1)
    Scope.model_validate(example | {"expires": later, "active": ["nmap"]})
