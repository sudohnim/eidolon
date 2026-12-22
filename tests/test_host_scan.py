"""--scope: the scope file, the lookups and the report, end to end."""

import json
import sys

import pytest

from eidolon import main as cli
from eidolon.core.state import SourceResult
from eidolon.pipeline import hosts

IP = "93.184.216.34"


@pytest.fixture
def scan(tmp_path, monkeypatch):
    monkeypatch.setenv("TEST_MODE", "true")
    monkeypatch.setenv("RESULTS_OUTPUT_PATH", str(tmp_path / "out"))
    scope = tmp_path / "scope.toml"

    def _scan(*extra: str, body: str = f'hosts = ["{IP}", "10.0.0.5"]') -> str:
        scope.write_text(f'name = "Example LLC"\nexpires = 2999-01-01\n{body}')
        auth = ["--authorized-by", "op", "--reason", "test"]
        argv = ["eidolon", "--scope", str(scope), *auth, *extra]
        monkeypatch.setattr(sys, "argv", argv)
        cli.main()
        (md,) = (tmp_path / "out").glob("Example_LLC_*.md")
        return md.read_text()

    return _scan


def test_the_report_shows_hosts_cves_and_what_was_not_checked(scan, tmp_path, capsys):
    md = scan()
    assert md.startswith("# Host Exposure Report")
    assert f"### Host {IP}" in md
    assert "Open ports that Shodan saw: 80, 443, 8080" in md
    assert "canonical ubuntu_linux: NOT CHECKED, the version is unknown" in md
    assert "CVE-2021-40438 (9.0 critical, **attackers use it now**)" in md
    assert "CVE-2021-44228 (not scored)" in md
    assert f"CVE-2021-40438 apache http_server 2.4.7 on {IP}" in md
    assert "No data for: 10.0.0.5" in md
    assert "Passive lookup: this scan sent no traffic" in md
    assert f"- `{IP}` (input" in md
    assert "Risk Score" not in md
    assert "10.0.0.5: a private address" in capsys.readouterr().out
    assert list((tmp_path / "out").glob("*.pdf"))


def test_only_host_sources_run(scan, tmp_path):
    scan()
    (dump,) = (tmp_path / "out").glob("*.json")
    results = json.loads(dump.read_text())["results"]
    assert {name.split()[0] for name in results} == {"Shodan", "NVD", "CVE.org"}


NMAP = f'hosts = ["{IP}", "10.0.0.5"]\nactive = ["nmap"]'


def test_nmap_adds_services_and_private_hosts(scan):
    md = scan(body=NMAP)
    assert "Active scan: Nmap sent traffic to the hosts." in md
    assert "Open ports that Shodan and Nmap saw: 80, 443, 2222, 8080" in md
    assert "Service: 443/tcp http over TLS Apache httpd 2.4.7" in md
    assert "openbsd openssh 6.6.1p1: 2 possible CVEs" in md
    assert "Open ports that Nmap saw: 80" in md
    assert "No data for" not in md


def test_nikto_checks_the_web_servers_that_nmap_found(scan, tmp_path):
    md = scan(body=NMAP.replace('"nmap"', '"nmap", "nikto"'))
    assert "Active scan: Nmap, Nikto sent traffic to the hosts." in md
    assert f"### Possible Issues on {IP}" in md
    assert f"backup file found. (low, https://{IP}:443/backup.zip)" in md
    (dump,) = (tmp_path / "out").glob("*.json")
    results = json.loads(dump.read_text())["results"]
    sites = {n for n in results if n.startswith("Nikto")}
    assert sites == {f"Nikto https://{IP}:443", "Nikto http://10.0.0.5:80"}


def test_openvas_issues_come_first(scan):
    md = scan(body=NMAP.replace('"nmap"', '"nmap", "nikto", "openvas"'))
    first, second = md.index("Weak SSH key exchange"), md.index("backup file found")
    assert first < second
    assert "(7.5 high, 2222/tcp, CVE-2020-0001) Solution: Disable the" in md


def test_an_active_tool_does_not_go_around_the_proxy(scan, monkeypatch):
    monkeypatch.setenv("EIDOLON_PROXY", "http://127.0.0.1:9")
    assert "**Nmap:** not checked - this tool cannot use the proxy" in scan(body=NMAP)


def test_a_failed_lookup_never_reads_as_clean(scan, monkeypatch):
    real = hosts.collect

    def collect(tool, inp):
        if tool.name == "nvd":
            return SourceResult(name="nvd", status="error", detail="down")
        return real(tool, inp)

    monkeypatch.setattr(hosts, "collect", collect)
    md = scan()
    assert "apache http_server 2.4.7: NOT CHECKED, the CVE lookup failed" in md
    assert "**NVD apache http_server 2.4.7:** FAILED. The result is unknown." in md


@pytest.mark.parametrize(
    "extra, body, message",
    [
        (["--email", "a@b.com"], 'hosts = ["8.8.8.8"]', "cannot be combined"),
        ([], 'hosts = ["10.0.0.0/8"]', "the limit is 256"),
        ([], 'hosts = ["8.8.8.8"]\nactive = ["nikto"]', "nikto needs nmap"),
    ],
)
def test_a_bad_request_stops_before_any_lookup(scan, monkeypatch, extra, body, message):
    monkeypatch.setattr(hosts, "collect", lambda *a: pytest.fail("a lookup ran"))
    with pytest.raises(SystemExit, match=message):
        scan(*extra, body=body)


def test_people_scan_checks_the_hosts_of_registered_domains(monkeypatch):
    from eidolon.core.findings import ExposedHost, Finding
    from eidolon.core.state import ScanState, SourceResult
    from eidolon.pipeline import collect as mod

    def domain(name, active):
        payload = {"domain": name, "active": active}
        return Finding(kind="registered_domain", dedup_key=name, payload=payload)

    def fake_collect(tool, inp):
        host = ExposedHost(dedup_key=f"host:{inp.ip}", title=inp.ip, ip=inp.ip)
        return SourceResult(name="shodan", findings=[host])

    dns = {"jane.com": "93.184.216.34", "lan.jane.com": "10.0.0.5"}
    monkeypatch.setenv("TEST_MODE", "false")
    monkeypatch.setattr(mod.socket, "gethostbyname", dns.__getitem__)
    monkeypatch.setattr(mod, "collect", fake_collect)
    findings = [domain("jane.com", True), domain("lan.jane.com", True)]
    findings.append(domain("expired.com", False))
    out = mod.shodan_node(ScanState(raw_input="x", findings=findings))
    [host] = out.findings_of(ExposedHost)
    assert host.title == "93.184.216.34 (jane.com)"

    monkeypatch.setenv("EIDOLON_PROXY", "http://127.0.0.1:9")
    assert mod._domain_ips(ScanState(raw_input="x", findings=findings)) == {}
