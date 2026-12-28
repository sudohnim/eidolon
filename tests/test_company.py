"""--company: what a company has online, who owns it, and what is new."""

import json
import sys
from datetime import datetime, timezone

import pytest

from eidolon import commands
from eidolon import main as cli
from eidolon.core import authorization, runner
from eidolon.core.assets import Asset
from eidolon.core.authorization import Authorization
from eidolon.core.domains import registrable
from eidolon.core.findings import Vulnerability
from eidolon.core.repository import load, load_scan_state
from eidolon.core.scope import Scope
from eidolon.core.state import ScanDiff, ScanState, SourceResult
from eidolon.pipeline import company, exposures
from eidolon.report import render
from eidolon.sources.certspotter import CertSpotter, CertSpotterOutput
from eidolon.sources.crtsh import Crtsh, CrtshOrg, CrtshOrgOutput, CrtshOutput
from eidolon.sources.dns_records import DnsRecords
from eidolon.sources.hostsearch import HostSearch, HostSearchOutput
from eidolon.sources.rdap import Rdap, RdapOutput, _owner
from eidolon.sources.shodan import ShodanOutput

OWN, RENTED, CDN, CROWDED = "8.8.8.1", "8.8.4.4", "1.1.1.1", "9.9.9.9"
LATER = "2999-01-01T00:00:00"


class World:
    """A small internet that the sources read."""

    def __init__(self):
        self.names = {"example.com": {"example.com": LATER, "vpn.example.com": LATER}}
        self.expired = {}
        self.shared = {}
        self.issued = {}
        self.ns = {}
        self.dns = {"example.com": (RENTED, ""), "vpn.example.com": (OWN, "")}
        self.networks = {CDN: "CLOUDFLARENET"}
        self.owners = {OWN: "Example, Inc."}
        self.ports = {OWN: [443, 3389], RENTED: [443, 6379], CDN: [6379]}
        self.hostnames = {}
        self.broken = set()
        self.dmarc = "v=DMARC1; p=reject"
        self.wildcard = []
        self.listed = []

    def collect(self, tool, inp):
        if tool.name in self.broken:
            return SourceResult(name=tool.name, status="error", detail="down")
        out = getattr(self, f"_{tool.name}", lambda inp: tool.output_schema())(inp)
        for f in (findings := tool.to_findings(out)):
            f.sources = [tool.name]
        return SourceResult(name=tool.name, findings=findings)

    def _crtsh(self, inp):
        old = self.expired.items() if inp.domain == "example.com" else ()
        names = [{"name": n, "last_expiry": e} for n, e in old]
        return CrtshOutput.model_validate({"names": names})

    def _crtsh_org(self, inp):
        return CrtshOrgOutput(domains=self.issued)

    def _certspotter(self, inp):
        return CertSpotterOutput(
            names=self.names.get(inp.domain, {}),
            shared=self.shared if inp.domain == "example.com" else {},
        )

    def _hostsearch(self, inp):
        return HostSearchOutput(names=self.listed)

    def _dns(self, inp):
        hosts = [
            {
                "host": name,
                "cname": self.dns[name][1],
                "dangling": not self.dns[name][0],
                "ips": [
                    {"ip": ip, "as_name": self.networks.get(ip, "RENTALS")}
                    for ip in [self.dns[name][0]]
                    if ip
                ],
            }
            for name in dict.fromkeys([inp.domain, *inp.hosts])
            if name in self.dns
        ]
        apex = {
            "ns": [self.ns.get(inp.domain, "ns1.registrar.net")],
            "dmarc": self.dmarc,
            "wildcard": self.wildcard,
        }
        return DnsRecords.output_schema.model_validate(
            {"domain": inp.domain, "apex": apex, "hosts": hosts}
        )

    def _rdap(self, inp):
        owner = self.owners.get(inp.ip, "Rentals Ltd")
        return RdapOutput(ip=inp.ip, owner=owner, networks=[f"{inp.ip}/32"])

    def _shodan(self, inp):
        ports = self.ports.get(inp.ip)
        host = {"ip": inp.ip, "ports": ports, "hostnames": self.hostnames.get(inp.ip)}
        host["hostnames"] = host["hostnames"] or []
        return ShodanOutput.model_validate({"hosts": [host] if ports else []})


@pytest.fixture
def world(tmp_path, monkeypatch):
    monkeypatch.setenv("TEST_MODE", "true")
    monkeypatch.setenv("RESULTS_OUTPUT_PATH", str(tmp_path))
    world = World()
    monkeypatch.setattr(company, "collect", world.collect)
    monkeypatch.setattr(company, "RETRY_WAIT_S", 0)
    return world


def scan(*not_mine, scope=None, domain="example.com"):
    auth = Authorization(operator="op", reason="test")
    result = runner.run_company_scan(
        "Example Inc", [domain], list(not_mine), authorization=auth, scope=scope
    )
    assets = load_scan_state(result.scan_id)["assets"]
    return result, {a["value"]: a for a in assets}


def text(result):
    return render(load(result.scan_id))


def test_the_owner_of_an_address_needs_a_proof(world):
    world.dns |= {"www.example.com": (CDN, ""), "blog.example.com": (CROWDED, "")}
    world.names["example.com"]["blog.example.com"] = LATER
    world.ports[CROWDED] = [6379]
    world.hostnames[CROWDED] = ["a.org", "b.org", "c.org"]
    result, assets = scan()
    owners = {ip: assets[ip]["owner"] for ip in (OWN, RENTED, CDN, CROWDED)}
    assert owners == {
        OWN: "company",
        RENTED: "unclear",
        CDN: "provider",
        CROWDED: "provider",
    }
    md = text(result)
    assert "names Example, Inc. as the owner" in md
    # a weak point on a shared address belongs to the provider
    assert f"Where: {OWN} (vpn.example.com)" in md
    assert f"Where: {RENTED} (example.com)" in md
    assert f"Where: {CDN}" not in md and f"Where: {CROWDED}" not in md


def test_the_name_on_a_rented_address_is_the_second_sign(world):
    world.hostnames[RENTED] = ["example.com", "host-4.rentals.net"]
    _, assets = scan()
    assert assets[RENTED]["owner"] == "company"


def test_a_domain_needs_two_signs_and_then_starts_a_new_search(world):
    world.shared = {"example.net": 2, "stranger.org": 1}
    world.issued = {"example.net": 1}
    world.names["example.net"] = {"db.example.net": LATER}
    world.dns |= {"db.example.net": (RENTED, "")}
    result, assets = scan()
    assert assets["example.net"]["owner"] == "company"
    assert assets["db.example.net"]["owner"] == "company"
    assert assets["stranger.org"]["owner"] == "unclear"
    assert "Is This Domain Yours?" in text(result)
    for not_mine in (["example.net"], []):  # the next scan remembers it
        _, assets = scan(*not_mine)
        assert "example.net" not in assets and "db.example.net" not in assets


def test_the_company_name_server_is_a_sign(world):
    world.shared = {"example.net": 1}
    world.ns["example.net"] = "ns1.example.com"
    _, assets = scan()
    assert assets["example.net"]["owner"] == "company"


def test_a_certificate_with_many_strangers_proves_nothing(world):
    world.shared = {f"stranger{n}.org": 1 for n in range(41)}
    result, assets = scan()
    assert not [a for a in assets if a.startswith("stranger")]
    assert any("41 other domains share them" in s for s in result.skipped_sources)


def test_the_same_server_is_the_second_sign(world):
    world.shared = {"example.net": 1, "stranger.org": 1}
    world.dns |= {"example.net": (RENTED, ""), "stranger.org": (CDN, "")}
    world.dns["www.example.com"] = (CDN, "")
    result, assets = scan()
    assert assets["example.net"]["owner"] == "company"
    assert "it is on the same server as example.com" in text(result)
    # everybody can be on the same CDN address
    assert assets["stranger.org"]["owner"] == "unclear"


def test_an_unproven_domain_is_no_stranger_on_the_company_server(world):
    siblings = ["a.org", "b.org", "c.org"]
    world.shared = dict.fromkeys(siblings, 1)
    world.hostnames[RENTED] = ["example.com", *siblings]
    world.names["a.org"] = {"db.a.org": LATER}
    world.dns["db.a.org"] = (CDN, "")
    result, assets = scan()
    assert {assets[v]["owner"] for v in [RENTED, *siblings]} == {"company"}
    # the search goes on from a domain that the address proved
    assert "db.a.org" in assets
    assert "Shodan saw it on the same server as example.com" in text(result)


def test_the_signs_of_the_last_scan_still_count(world):
    world.shared = {"a.org": 1, "b.org": 1, "c.org": 1}
    _, assets = scan()
    assert assets["a.org"]["owner"] == "unclear"
    world.broken = {"certspotter"}
    world.hostnames[RENTED] = ["example.com", "a.org", "b.org", "c.org"]
    _, assets = scan()
    assert assets[RENTED]["owner"] == assets["a.org"]["owner"] == "company"


def test_the_same_weak_point_is_shown_once(world):
    world.dmarc = ""
    world.shared, world.issued = {"example.net": 1}, {"example.net": 1}
    result, _ = scan()
    assert text(result).count("has no DMARC rule") == 1
    assert "Where: example.com, example.net" in text(result)
    assert "last seen" not in text(result) and "NEW" not in text(result)


def test_the_limit_of_cert_spotter_makes_one_row(world, monkeypatch):
    def collect(tool, inp):
        if tool.name == "certspotter":
            detail = "Client error '429 Too Many Requests'"
            return SourceResult(name=tool.name, status="error", detail=detail)
        return world.collect(tool, inp)

    scan_ = company._Scan("Example Inc", ["a.com", "b.com", "c.com"], set())
    monkeypatch.setattr(company, "collect", collect)
    for domain in scan_.domains:
        assert scan_.valid_certificates(domain) == ([], False)
    rows = [r.detail for r in scan_.results.values() if r.status == "skipped"]
    assert len(rows) == 1 and "not checked for a.com, b.com, c.com" in rows[0]


def test_names_without_a_certificate(world):
    world.dns |= {"mail.example.com": (OWN, ""), "scan.example.com": (OWN, "")}
    world.listed = ["scan.example.com"]
    _, assets = scan()
    assert {"mail.example.com", "scan.example.com"} <= set(assets)


def test_a_wildcard_record_makes_no_names(world):
    world.wildcard = [RENTED]
    world.dns |= {"mail.example.com": (RENTED, ""), "db.example.com": (OWN, "")}
    _, assets = scan()
    assert "mail.example.com" not in assets and "db.example.com" in assets


def test_forged_email(world):
    find = exposures.forged_email
    assert not find({"a.com": "v=DMARC1; p=quarantine", "b.com": None})
    watch, none = find({"a.com": "v=DMARC1; p=none", "b.com": ""})
    assert "only watches" in watch.title and "has no DMARC rule" in none.title


@pytest.mark.parametrize(
    "network, shared",
    [
        ("AKAMAI-LINODE-AP - Akamai Connected Cloud, SG", False),
        ("AKAMAI-ASN1 - Akamai International B.V., NL", True),
        ("CLOUDFLARENET - Cloudflare, Inc., US", True),
        ("DIGITALOCEAN-ASN, US", False),
    ],
)
def test_a_rented_server_is_not_a_shared_network(network, shared):
    assert company.is_shared_network(network) == shared


def test_the_exposures(world):
    world.names["example.com"] |= {"shop.example.com": LATER}
    world.dns |= {
        "shop.example.com": ("", "old-shop.herokuapp.com"),
        "old.example.com": (RENTED, ""),
        "alias.example.com": ("", "gone.example.com"),
    }
    world.expired = {
        "old.example.com": "2020-01-01T00:00:00",
        "vpn.example.com": "2020-01-01T00:00:00",
        "alias.example.com": "2020-01-01T00:00:00",
    }
    result, _ = scan()
    md = text(result)
    assert "Port 3389 is open to the internet. It is usually Windows remote" in md
    assert "points to old-shop.herokuapp.com, which does not exist" in md
    assert "The last public certificate for this name ended on 2020-01-01" in md
    # vpn has a newer certificate, and alias points to the company itself
    assert "Where: old.example.com" in md
    assert "Where: vpn" not in md and "Where: alias" not in md
    assert any(OWN in r and "vpn.example.com" in r for r in result.top_risks)


def test_a_wildcard_certificate_covers_the_name():
    old = {"a.example.com": "2020-01-01T00:00:00"}
    find = exposures.expired_certificates
    assert find({"a.example.com"}, old, set())
    assert not find({"a.example.com"}, old, {"*.example.com"})


def test_no_certificate_is_called_expired_without_the_full_list(world):
    world.expired = {"vpn.example.com": "2020-01-01T00:00:00"}
    world.broken = {"certspotter"}
    result, _ = scan()
    assert "The last public certificate" not in text(result)


def test_the_next_scan_continues_the_inventory(world):
    result, first = scan()
    assert result.alerts == []
    result, _ = scan()
    assert result.alerts == []

    world.names["example.com"]["new.example.com"] = LATER
    world.dns["new.example.com"] = (OWN, "")
    world.ports[OWN] = [443, 3389, 3306]
    del world.dns["vpn.example.com"]
    result, assets = scan()
    assert result.alerts == [
        "New risk: Port 3306 is open to the internet. It is usually a MySQL database "
        f"({OWN})",
        "New name: new.example.com",
    ]
    assert assets["vpn.example.com"]["state"] == "gone"
    assert assets["example.com"]["first_seen"] == first["example.com"]["first_seen"]
    assert "Not Online Any More" in text(result)
    assert "Under example.com: new.example.com (NEW)" in text(result)


def test_another_company_with_the_same_name_has_its_own_inventory(world):
    scan()
    world.dns["example.org"] = (OWN, "")
    result, assets = scan(domain="example.org")
    assert "example.com" not in assets and result.alerts == []
    _, assets = scan()
    assert "example.org" not in assets and "vpn.example.com" in assets


def test_a_domain_of_another_company_leaves_the_file(world):
    world.shared, world.issued = {"example.net": 2}, {"example.net": 1}
    scan()
    scan("example.net")
    world.shared = world.issued = {}
    _, assets = scan(domain="example.net")
    assert "example.com" not in assets


def test_a_source_that_is_down_removes_nothing(world):
    world.shared = {"example.net": 1, "stranger.org": 1}
    world.issued = {"example.net": 1}
    scan()
    world.broken = {"dns", "certspotter", "crtsh", "crtsh_org"}
    result, assets = scan()
    owners = {v: a["owner"] for v, a in assets.items()}
    assert owners.pop("stranger.org") == "unclear"
    assert {assets[v]["state"] for v in owners} == {"unknown"}
    assert {"example.net", "stranger.org", "vpn.example.com", OWN} <= set(assets)
    world.broken = set()
    result, assets = scan()
    assert {a["state"] for a in assets.values()} == {"active"}
    assert result.alerts == []


def test_the_scope_file_adds_the_active_tools(world, tmp_path, monkeypatch):
    ip = "93.184.216.34"  # the host in the Nmap fixture
    world.dns["vpn.example.com"] = (ip, "")
    world.ports[ip] = [443, 3389]
    result, _ = scan()
    md = text(result)
    assert "Passive lookup: this scan sent no traffic" in md
    assert 'hosts = ["example.com", "vpn.example.com"]' in md
    assert "port 3389, seen by Shodan" in md

    path = tmp_path / "scope.toml"
    path.write_text(
        f'name = "x"\nexpires = 2999-01-01\nhosts = ["{ip}", "10.0.0.5"]\n'
        'active = ["nmap", "nikto"]'
    )
    seen = []
    monkeypatch.setattr(
        authorization, "record_authorization", lambda *_, **kw: seen.append(kw)
    )
    result, assets = scan(scope=Scope.load(path))
    assert seen[0]["target"] == (
        f"Example Inc: example.com (active: nmap, nikto on {ip}, 10.0.0.5)"
    )
    md = text(result)
    assert "Active scan: Nmap, Nikto sent traffic to the hosts." in md
    assert "port 3389, Nmap did not find it open now" in md
    assert "backup file found" in md and "Test Your Own Hosts" not in md
    assert assets["10.0.0.5"]["evidence"] == ["your scope file lists it"]


def test_the_cli_runs_every_source_and_the_alert_command(tmp_path, monkeypatch):
    monkeypatch.setenv("TEST_MODE", "true")
    monkeypatch.setenv("RESULTS_OUTPUT_PATH", str(tmp_path / "out"))
    code = f"import sys; open({str(tmp_path / 'alert')!r}, 'w').write(sys.stdin.read())"
    monkeypatch.setenv("EIDOLON_ALERT_COMMAND", f'{sys.executable} -c "{code}"')
    auth = ["--authorized-by", "op", "--reason", "test"]
    argv = ["eidolon", "--company", "Example LLC", "--domain", "www.example.com"]
    monkeypatch.setattr(sys, "argv", [*argv, *auth])
    cli.main()
    assert not (tmp_path / "alert").exists()
    (dump,) = (tmp_path / "out").glob("*.json")
    names = {r["name"] for r in json.loads(dump.read_text())["results"].values()}
    assert {"crtsh", "crtsh_org", "certspotter", "dns", "whoxy"} <= names

    alerts = ["New name: a.example.com"]
    commands._alert(runner.ScanResult(scan_id="x", identifier="x", alerts=alerts))
    assert (tmp_path / "alert").read_text().startswith("New name: a.example.com\n")


@pytest.mark.parametrize(
    "argv, message",
    [
        (["--company", "Example"], "needs --company and --domain"),
        (["--domain", "example.com"], "needs --company and --domain"),
        (["--company", "Example", "--domain", "localhost"], "invalid domain"),
        (["--company", "A B", "--domain", "a.com", "--name", "A B"], "combined"),
    ],
)
def test_a_bad_company_request_is_refused(argv, message, monkeypatch):
    auth = ["--authorized-by", "op", "--reason", "test"]
    monkeypatch.setattr(sys, "argv", ["eidolon", *argv, *auth])
    with pytest.raises(SystemExit, match=message):
        cli.main()


def test_the_proxy_stops_a_company_scan(world, monkeypatch):
    monkeypatch.setenv("EIDOLON_PROXY", "http://127.0.0.1:9")
    with pytest.raises(ValueError, match="DNS does not use the proxy"):
        scan()


def test_the_exploited_flaws_of_a_product_are_one_risk():
    flaws = [
        Vulnerability(cve_id=c, product="httpd 2.4", hosts=[OWN], exploited=True)
        for c in ("CVE-1", "CVE-2")
    ]
    (risk,) = exposures.top_risks(flaws, {OWN: ["www.example.com"]})
    assert risk.startswith(f"{OWN}, www.example.com: attackers use 2 flaws in httpd")


def test_only_the_flaws_that_attackers_use_make_an_alert():
    now = datetime.now(timezone.utc)
    flaws = [
        Vulnerability(
            cve_id=f"CVE-{n}",
            product="httpd 2.4",
            hosts=[OWN],
            severity="critical",
            exploited=n < 2,
            first_seen=now,
            last_seen=now,
        )
        for n in range(9)
    ]
    state = ScanState(
        findings=flaws,
        diff=ScanDiff(compared=True),
        assets=[Asset(kind="domain", value="example.com", state="gone")],
    )
    assert runner._alerts(state) == [
        f"New risk: attackers use a flaw in httpd 2.4 on {OWN} (CVE-0, CVE-1)"
    ]


def test_same_company():
    assert company.same_company("Example Inc", "EXAMPLE, INC.")
    assert not company.same_company("Example Inc", "Example Labs Inc")
    assert not company.same_company("The Company", "Inc")


def test_registrable():
    assert registrable("a.b.example.co.uk") == "example.co.uk"
    assert registrable("one.github.io") == "one.github.io"
    assert registrable("8.8.8.8") == ""


def test_the_sources_read_the_answers():
    out = CertSpotterOutput()
    names = ["example.com", "*.example.com", "www.other.org", "other.org"]
    CertSpotter._add(out, "example.com", {"dns_names": names, "not_after": LATER})
    assert out.names == {"example.com": LATER, "*.example.com": LATER}
    assert out.shared == {"other.org": 1}
    names = ["lists.example.com", "guest.org"]
    CertSpotter._add(out, "example.com", {"dns_names": names, "not_after": LATER})
    assert "guest.org" not in out.shared
    card = ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Example"]]]
    assert _owner([{"roles": ["abuse"]}, {"roles": ["registrant"]}]) == ""
    assert _owner([{"roles": ["registrant"], "vcardArray": card}]) == "Example"


@pytest.mark.parametrize(
    "tool", [CertSpotter, Crtsh, CrtshOrg, DnsRecords, HostSearch, Rdap]
)
def test_each_fixture_fits_its_source(tool):
    from eidolon.utils import load_fixture

    tool.output_schema.model_validate(load_fixture(tool.name))


def test_many_domains_at_the_same_time_lose_nothing(world, monkeypatch):
    many = [f"d{n}.com" for n in range(100)]
    world.names |= {d: {f"www.{d}": LATER} for d in many}
    world.dns |= {f"www.{d}": (OWN, "") for d in many}
    limit = SourceResult(name="hostsearch", detail="HTTP 429")
    collect = world.collect
    monkeypatch.setattr(
        company,
        "collect",
        lambda tool, inp: limit if tool.name == "hostsearch" else collect(tool, inp),
    )
    monkeypatch.setattr(company, "MAX_DOMAINS", 200)
    before = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    try:
        search = company._Scan("Example Inc", many, set())
        search.find_domains(many)
    finally:
        sys.setswitchinterval(before)
    assert {f"www.{d}" for d in many} <= set(search.hosts)
    [row] = [r for n, r in search.results.items() if n.startswith("Host search")]
    assert all(f"{d}," in row.detail or f"{d} -" in row.detail for d in many)
