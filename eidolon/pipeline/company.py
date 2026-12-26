"""Company scan: from one domain to everything that the company has online.

It reads certificate logs, DNS, the IP registers and Shodan, and sends no traffic
to a host of the company. A scope file that the user wrote adds the active tools,
on its hosts only. Each new domain starts the search again. One sign is not a
proof: a domain or an address belongs to the company only when the user says so,
when the IP register names the company, or when two different signs agree.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any, cast

from eidolon.core import subjects
from eidolon.core.assets import Asset, continue_inventory
from eidolon.core.authorization import Authorization
from eidolon.core.domains import registrable
from eidolon.core.egress import resolve_policy
from eidolon.core.findings import (
    Confidence,
    ExposedHost,
    Finding,
    HostIssue,
    Severity,
    StaffLeak,
    Vulnerability,
)
from eidolon.core.scope import Scope
from eidolon.core.state import (
    AnalysisResult,
    InputClassification,
    ScanState,
    Selector,
    SourceResult,
    StaffScan,
)
from eidolon.pipeline import exposures
from eidolon.pipeline.cves import look_up_cves, skipped
from eidolon.pipeline.hosts import active_scan
from eidolon.pipeline.staff import scan_people, staff_leaks
from eidolon.pipeline.steps import monitoring_node, save_node
from eidolon.sources.base import Tool, collect
from eidolon.sources.certspotter import CertSpotter
from eidolon.sources.crtsh import Crtsh, CrtshOrg
from eidolon.sources.dns_records import DnsInput, DnsRecords
from eidolon.sources.hostsearch import HostSearch
from eidolon.sources.inputs import CompanyInput, DomainInput, IpInput
from eidolon.sources.rdap import Rdap
from eidolon.sources.shodan import Shodan
from eidolon.sources.whoxy import Whoxy

logger = logging.getLogger(__name__)

MAX_DOMAINS = 20
MAX_CANDIDATES = 40
MAX_ADDRESSES = 50
MAX_NETWORK = 256
MAX_PRODUCTS = 20
#: a certificate with more other domains than this is from a shared service
MAX_SHARED = 40
#: crt.sh often fails, and then works some seconds later
RETRY_WAIT_S = 8.0
#: an address with this many domains of strangers is shared hosting
MAX_STRANGERS = 3

#: networks where many customers share one address
_SHARED_NETWORK = re.compile(
    r"cloudflare|akamai|fastly|cloudfront|edgecast|incapsula|imperva|sucuri|"
    r"stackpath|bunny|squarespace|shopify|wix|automattic|weebly|netlify|vercel|"
    r"github|godaddy|unified ?layer|newfold|bluehost|hostgator|wpengine",
    re.I,
)
#: servers for rent, from a company that also has a shared network
_RENTED_NETWORK = re.compile(r"linode|connected cloud", re.I)
#: names that small companies often use, and that can have no certificate
COMMON_NAMES = (
    "admin api app autodiscover backup beta blog cloud cpanel crm db demo dev docs "
    "erp extranet files ftp git gitlab grafana help intranet jenkins jira login m "
    "mail monitor mx mysql new nas ns1 ns2 old owa phpmyadmin portal rdp remote "
    "server shop smtp sql sso staging status stage support test uat vpn webmail wiki"
).split()

_FREE_LIMIT = re.compile("429|API count exceeded")
#: crt.sh also answers 404 when it is busy
_BUSY = re.compile("Server error|404")

_LEGAL_FORM = {"inc", "llc", "ltd", "corp", "corporation", "co", "company", "limited"}
_LEGAL_FORM |= {"gmbh", "ag", "sa", "bv", "plc", "lp", "llp", "the"}


def _company_words(text: str) -> list[str]:
    words = re.findall(r"[a-z0-9]+", text.lower().replace("'", ""))
    return [w for w in words if w not in _LEGAL_FORM]


def same_company(name: str, other: str) -> bool:
    """The same words, without "Inc" or "LLC"."""
    return bool(_company_words(name)) and _company_words(name) == _company_words(other)


def is_shared_network(as_name: str) -> bool:
    return bool(_SHARED_NETWORK.search(as_name)) and not _RENTED_NETWORK.search(as_name)


def _dns_signs(apex: dict[str, Any], owned: set[str]) -> dict[str, str]:
    """A domain that the company's own servers run. A name server and a mail
    server count once, because one provider often runs both."""
    for label, hosts in (
        ("name server", apex["ns"]),
        ("DNS contact", [apex["soa"]]),
        ("mail server", [mx.split()[-1] for mx in apex["mx"]]),
    ):
        for host in hosts:
            if (domain := registrable(host)) in owned:
                return {"dns": f"its {label} is under {domain}"}
    return {}


def _own_ips(host: dict[str, Any]) -> set[str]:
    """The addresses of a host, without those that strangers share."""
    return {i["ip"] for i in host["ips"] if not is_shared_network(i["as_name"])}


class _Scan:
    """The state of the search while it goes from domain to domain."""

    def __init__(self, company: str, given: list[str], rejected: set[str]) -> None:
        self.company = company
        self.rejected = rejected
        self.results: dict[str, SourceResult] = {}
        self.domains = {
            d: Asset(kind="domain", value=d, owner="company", evidence=["you gave it"])
            for d in given
        }
        #: domain -> kind of sign -> the sign
        self.signs: dict[str, dict[str, str]] = {}
        self.apex: dict[str, dict[str, Any]] = {}
        self.hosts: dict[str, dict[str, Any]] = {}
        self.candidate_ips: dict[str, set[str]] = {}
        self.names: dict[str, set[str]] = {}
        self.last_expiry: dict[str, str] = {}
        self.valid: set[str] = set()
        self.certified: set[str] = set()
        #: the other addresses in the networks of the company
        self.neighbors: dict[str, SourceResult] = {}
        #: source -> the domains that its free limit left out
        self.over_limit: dict[str, set[str]] = {}
        #: names and domains that this scan could not check
        self.unknown: set[str] = set()
        self.no_register = False

    def run(self, label: str, tool: Tool, inp: Any) -> list[Any]:
        if label in self.results:  # a second round over the same addresses
            return self.results[label].findings
        result = collect(tool, inp)
        for _ in range(2):
            if tool.vendor != "crt.sh" or not _BUSY.search(result.detail or ""):
                break
            time.sleep(RETRY_WAIT_S)
            result = collect(tool, inp)
        self.results[label] = result
        return result.findings

    def run_free(self, source: str, tool: Tool, domain: str) -> list[Any]:
        """Run a source with a small free limit, until it says that the limit is
        used. All the domains that are left out share one row in the report."""
        label = f"{source} {domain}"
        if source not in self.over_limit:
            found = self.run(label, tool, DomainInput(domain=domain))
            if not _FREE_LIMIT.search(self.results[label].detail or ""):
                return found
            del self.results[label]
        left_out = self.over_limit.setdefault(source, set())
        left_out.add(domain)
        detail = (
            f"not checked for {', '.join(sorted(left_out))} - the free limit is used, "
            "so scan again later"
        )
        # the name of the tool tells the comparison that this source did not finish
        self.results[source] = skipped(tool.name, detail)
        return []

    def owned(self) -> set[str]:
        return {d for d, a in self.domains.items() if a.owner == "company"}

    def add_sign(self, domain: str, kind: str, text: str) -> None:
        if domain not in self.rejected and domain not in self.owned():
            self.signs.setdefault(domain, {}).setdefault(kind, text)

    # ── domains ──────────────────────────────────────────────────────────────

    def by_company_name(self) -> None:
        for f in self.run(
            f"crt.sh company {self.company}",
            CrtshOrg(),
            CompanyInput(company=self.company),
        ):
            text = f"a certificate authority issued its certificate to {self.company}"
            self.add_sign(f.title, "certificate name", text)
        for f in self.run(
            f"Whoxy {self.company}", Whoxy(), CompanyInput(company=self.company)
        ):
            company = str(f.payload.get("company") or "")
            if f.payload.get("active") is not False and same_company(
                self.company, company
            ):
                text = f"its registration names {company}"
                self.add_sign(registrable(f.title), "registration", text)

    def read_certificates(self, domain: str) -> None:
        with ThreadPoolExecutor(3) as pool:
            old = pool.submit(
                self.run, f"crt.sh {domain}", Crtsh(), DomainInput(domain=domain)
            )
            valid = pool.submit(self.valid_certificates, domain)
            listed = pool.submit(self.run_free, "Host search", HostSearch(), domain)
        expiry = {f.title: str(f.payload["last_expiry"]) for f in old.result()}
        found, complete = valid.result()
        current = {f.title for f in found if f.kind == "subdomain"}
        self.names.setdefault(domain, set()).update(
            expiry, current, (f.title for f in listed.result())
        )
        self.certified |= {*expiry, *current}
        self.valid |= current
        if complete:  # else no certificate can be called expired
            self.last_expiry |= expiry
        related = [f.title for f in found if f.kind == "related_domain"]
        if len(related) > MAX_SHARED:
            label = f"Shared certificates of {domain}"
            detail = (
                f"not used - {len(related)} other domains share them, so they come "
                "from a shared service"
            )
            self.results[label] = skipped(label, detail)
            return
        for other in related:
            text = f"one certificate covers it and {domain}"
            self.add_sign(other, "shared certificate", text)

    def valid_certificates(self, domain: str) -> tuple[list[Any], bool]:
        """The findings of Cert Spotter, and whether they are the full list."""
        found = self.run_free("Cert Spotter", CertSpotter(), domain)
        result = self.results.get(f"Cert Spotter {domain}")
        return found, bool(result and result.status == "ok" and not result.detail)

    def read_dns(self, domain: str) -> None:
        names = {n for n in self.names[domain] if not n.startswith("*.")}
        guesses = {f"{word}.{domain}" for word in ("www", *COMMON_NAMES)} - names
        inp = DnsInput(domain=domain, hosts=[*sorted(names), *sorted(guesses)])
        label = f"DNS {domain}"
        found = self.run(label, DnsRecords(), inp)
        if self.results[label].status != "ok":
            self.unknown |= {domain, *names}
            self.domains[domain].state = "unknown"
        for f in found:
            if f.kind == "dns_apex":
                self.apex[domain] = f.payload
                self.unknown |= set(f.payload["unanswered"])
        # with a wildcard record, every guess seems to exist
        anywhere = set(self.apex.get(domain, {}).get("wildcard", []))
        certain = {domain, *self.certified}
        for f in found:
            if f.kind == "dns_host" and registrable(f.title) == domain:
                ips = {i["ip"] for i in f.payload["ips"] if ":" not in i["ip"]}
                if f.title in certain or not (ips and ips <= anywhere):
                    self.hosts[f.title] = f.payload

    def judge(self) -> list[str]:
        """The candidates that now have two signs."""
        waiting = [d for d in self.signs if d not in self.domains]
        new = [d for d in waiting if d not in self.apex][:MAX_CANDIDATES]
        with ThreadPoolExecutor(5) as pool:
            found = pool.map(
                lambda d: list(collect(DnsRecords(), DnsInput(domain=d)).findings), new
            )
            findings: list[Any]
            for domain, findings in zip(new, found):
                for f in findings:
                    if f.kind == "dns_apex":
                        self.apex[domain] = f.payload
                    elif f.title == domain:
                        self.candidate_ips[domain] = _own_ips(f.payload)
                self.apex.setdefault(domain, {})
        ours = {
            ip: name
            for name, host in sorted(self.hosts.items(), reverse=True)
            for ip in _own_ips(host)
        }
        proven = []
        for domain in waiting:
            signs = self.signs[domain]
            if apex := self.apex.get(domain):
                signs |= _dns_signs(apex, self.owned())
            if same := self.candidate_ips.get(domain, set()) & set(ours):
                name = ours[sorted(same)[0]]
                signs.setdefault("address", f"it is on the same server as {name}")
            if len(signs) >= 2:
                proven.append(domain)
        return proven

    def find_domains(self, todo: list[str]) -> None:
        while todo:
            logger.info("company: %d domains to read", len(todo))
            with ThreadPoolExecutor(4) as pool:
                list(pool.map(self.read_certificates, todo))
                list(pool.map(self.read_dns, todo))
            todo = self.adopt()

    def adopt(self) -> list[str]:
        """Add the candidates that are now proven, and return them."""
        new = []
        for domain in self.judge():
            if len(self.domains) >= MAX_DOMAINS:
                label = f"Certificates of {domain}"
                detail = f"not checked - the limit is {MAX_DOMAINS} domains"
                self.results[label] = skipped(label, detail)
                self.unknown.add(domain)
                continue
            self.domains[domain] = Asset(
                kind="domain",
                value=domain,
                owner="company",
                evidence=list(self.signs[domain].values()),
            )
            new.append(domain)
        return new

    def candidates(self) -> list[Asset]:
        return [
            Asset(kind="domain", value=d, evidence=list(signs.values()), signs=signs)
            for d, signs in sorted(self.signs.items())
            if d not in self.domains
        ]

    # ── addresses ────────────────────────────────────────────────────────────

    def find_addresses(self) -> tuple[list[Asset], list[ExposedHost]]:
        addresses: dict[str, Asset] = {}
        networks: dict[str, str] = {}
        old_ips = False
        for name, host in sorted(self.hosts.items()):
            for info in host["ips"]:
                ip = info["ip"]
                if ":" in ip:
                    old_ips = True
                    continue
                asset = addresses.setdefault(ip, Asset(kind="address", value=ip))
                asset.names.append(name)
                networks[ip] = info["as_name"]
        if old_ips:
            detail = "not checked - the free data of Shodan has only IPv4 addresses"
            self.results["IPv6 addresses"] = skipped("IPv6 addresses", detail)

        to_check: list[Asset] = []
        for ip, asset in addresses.items():
            outside = {
                target
                for name in asset.names
                if (target := self.hosts[name]["cname"])
                and registrable(target) not in self.owned()
            }
            if is_shared_network(networks[ip]):
                asset.owner = "provider"
                asset.evidence = [f"many customers share the network {networks[ip]}"]
            elif len(outside) and all(self.hosts[n]["cname"] for n in asset.names):
                asset.owner = "provider"
                asset.evidence = [f"the name points to {sorted(outside)[0]}"]
            elif len(to_check) < MAX_ADDRESSES:
                to_check.append(asset)
            else:
                label = f"Shodan {ip}"
                detail = f"not checked - the limit is {MAX_ADDRESSES} addresses"
                self.results[label] = skipped(label, detail)
        with ThreadPoolExecutor(4) as pool:
            found = list(pool.map(self.check_address, to_check))
        hosts = [h for h in found if h]
        hosts += self.read_networks(addresses)
        self.no_register = any(
            r.name == "rdap" and r.status != "ok" for r in self.results.values()
        )
        return list(addresses.values()), hosts

    def check_address(self, asset: Asset) -> ExposedHost | None:
        """Decide who runs an address, and return its open ports if it can be
        the company."""
        ip = asset.value
        register = self.run(f"IP register {ip}", Rdap(), IpInput(ip=ip))
        owner = register[0].payload["owner"] if register else ""
        found = self.run(f"Shodan {ip}", Shodan(), IpInput(ip=ip))
        host = next((f for f in found if f.ip == ip), None)
        seen = {d for h in (host.hostnames if host else []) if (d := registrable(h))}
        # a candidate is no stranger: a certificate already ties it to the company
        strangers = seen - self.owned() - set(self.signs)
        asset.evidence = [f"{asset.names[0]} points to it"]
        if same_company(self.company, owner):
            asset.owner = "company"
            asset.evidence.append(f"the IP register names {owner} as the owner")
        elif len(strangers) >= MAX_STRANGERS:
            asset.owner = "provider"
            asset.evidence = [f"Shodan saw {len(strangers)} domains of others on it"]
            return None
        else:
            if owner:
                asset.evidence.append(f"it is rented from {owner}")
            if ours := sorted(seen & self.owned()):
                asset.owner = "company"
                asset.evidence.append(f"Shodan saw {ours[0]} on it")
        if asset.owner == "company":
            for domain in seen & set(self.signs):
                text = f"Shodan saw it on the same server as {asset.names[0]}"
                self.add_sign(domain, "address", text)
        return host

    def look_up_neighbor(self, ip: str) -> SourceResult:
        if ip not in self.neighbors:
            self.neighbors[ip] = collect(Shodan(), IpInput(ip=ip))
        return self.neighbors[ip]

    def read_networks(self, addresses: dict[str, Asset]) -> list[ExposedHost]:
        """The other addresses in each network that the company owns."""
        blocks: dict[str, str] = {}
        for ip in addresses:
            register = self.results.get(f"IP register {ip}")
            networks: list[Any] = register.findings if register else []
            for data in (f.payload for f in networks):
                if same_company(self.company, data["owner"]):
                    blocks |= dict.fromkeys(data["networks"], data["owner"])
        hosts: list[ExposedHost] = []
        for block, owner in blocks.items():
            network = ipaddress.ip_network(block, strict=False)
            label = f"Shodan network {block}"
            if network.version != 4 or network.num_addresses > MAX_NETWORK:
                detail = f"not checked - it has more than {MAX_NETWORK} addresses"
                self.results[label] = skipped(label, detail)
                continue
            ips = [str(ip) for ip in network if str(ip) not in addresses]
            with ThreadPoolExecutor(4) as pool:
                lookups = list(pool.map(self.look_up_neighbor, ips))
            failed = [sr for sr in lookups if sr.status != "ok"]
            by_ip = {
                f.ip: f
                for sr in lookups
                for f in sr.findings
                if isinstance(f, ExposedHost) and f.ip in ips
            }
            self.results[label] = SourceResult(
                name="shodan",
                status="error" if failed else "ok",
                detail=f"{len(failed)} addresses gave no answer" if failed else None,
                summary=f"{len(ips)} addresses / {len(by_ip)} with open ports",
            )
            for ip, host in by_ip.items():
                addresses[ip] = Asset(
                    kind="address",
                    value=ip,
                    owner="company",
                    evidence=[f"it is in {block}, and the IP register names {owner}"],
                )
                hosts.append(host)
            if failed:
                self.unknown |= set(ips) - set(by_ip)
        return hosts


def _stolen_logins(findings: list[Finding], owned: set[str]) -> list[str]:
    """One risk per company host that a stolen login opens."""
    logins: dict[str, set[str]] = {}
    for f in findings:
        if isinstance(f, StaffLeak):
            for site in f.sites:
                if registrable(site) in owned:
                    logins.setdefault(site, set()).add(f.login)
    ranked = sorted(logins.items(), key=lambda x: (-len(x[1]), x[0]))
    return [
        f"{site}: malware stole the login of {', '.join(sorted(who)[:5])}"
        + (f" and {len(who) - 5} more" if len(who) > 5 else "")
        + ". Change each password, end the open sessions and clean the computer."
        for site, who in ranked
    ]


def _top_risks(findings: list[Finding], names: dict[str, list[str]]) -> list[str]:
    """The exposures that need work first, then the CVEs that attackers use."""
    issues = [
        f
        for f in findings
        if isinstance(f, HostIssue) and f.severity in (Severity.CRITICAL, Severity.HIGH)
    ]
    issues.sort(key=lambda f: f.severity != Severity.CRITICAL)
    risks = [
        f"{', '.join([f.ip, *names.get(f.ip, [])[:1]])}: {f.title}. {f.solution}"
        for f in issues
    ]
    exploited: dict[tuple[str, str], list[str]] = {}
    for f in findings:
        if isinstance(f, Vulnerability) and f.exploited:
            for ip in f.hosts:
                exploited.setdefault((ip, f.product), []).append(f.cve_id)
    return risks + [
        f"{', '.join([ip, *names.get(ip, [])[:1]])}: attackers use "
        f"{'a flaw' if len(cves) == 1 else f'{len(cves)} flaws'} in "
        f"{product or 'its software'} now ({', '.join(cves[:5])}). Confirm the "
        "version, then update."
        for (ip, product), cves in exploited.items()
    ]


def scan_company(
    company: str,
    domains: list[str],
    not_mine: list[str],
    authorization: Authorization,
    run_id: str,
    scope: Scope | None = None,
) -> ScanState:
    if resolve_policy("dns").proxy:
        raise ValueError("a company scan needs DNS, and DNS does not use the proxy")
    state = ScanState(
        run_id=run_id,
        authorization=authorization,
        classifications=[InputClassification(type="company", value=company)],
        mine=domains,
        not_mine=not_mine,
    )
    with subjects.edit(state) as subject:
        subject.add(subjects.Subject.of(state))
    state.not_mine = subject.not_mine
    rejected = set(subject.not_mine)
    before = [
        a
        for a in map(Asset.model_validate, subjects.last_scan(state).get("assets", []))
        if not {a.value, registrable(a.value)} & rejected
    ]
    scan = _Scan(company, domains, rejected)
    for asset in before:
        # a proven domain stays proven when a source does not answer today
        if asset.kind == "domain" and asset.owner == "company":
            kept = asset.model_copy(update={"state": "active"})
            scan.domains.setdefault(asset.value, kept)
        elif asset.kind == "domain":
            scan.signs[asset.value] = dict(asset.signs)
        elif asset.kind == "name":
            scan.names.setdefault(registrable(asset.value), set()).add(asset.value)
    scan.by_company_name()
    scan.find_domains(list(scan.domains))
    addresses, hosts = scan.find_addresses()
    if new := scan.adopt():  # the addresses can prove more domains
        scan.find_domains(new)
        addresses, hosts = scan.find_addresses()
    issues: list[Finding] = []
    staff: list[StaffScan] = []
    if scope and scope.staff:
        results, leaks = staff_leaks(scope.staff, scan.owned())
        scan.results |= results
        results, staff = scan_people(leaks, scope.staff, authorization)
        scan.results |= results
        issues += leaks
    if scope:
        targets, _ = scope.targets()
        results, seen = active_scan(scope, targets, list(hosts))
        scan.results |= results
        hosts = [f for f in seen if isinstance(f, ExposedHost)]
        issues += [f for f in seen if not isinstance(f, ExposedHost)]
        known = {a.value for a in addresses}
        addresses += [
            Asset(
                kind="address",
                value=ip,
                owner="company",
                evidence=["your scope file lists it"],
                names=names,
            )
            for ip, names in targets.items()
            if ip not in known
        ]

    owner_of = {a.value: a.owner for a in addresses}
    for host in hosts:
        proven = owner_of[host.ip] == "company"
        host.confidence = Confidence.PROBABLE if proven else Confidence.POSSIBLE
    cve_results, cves = look_up_cves(hosts, limit=MAX_PRODUCTS)
    dangling = {n: h["cname"] for n, h in scan.hosts.items() if h["dangling"]}
    findings: list[Finding] = [
        *hosts,
        *issues,
        *exposures.open_services(hosts),
        *exposures.dangling_names(dangling, scan.owned()),
        *exposures.forged_email(
            {d: scan.apex.get(d, {}).get("dmarc") for d in sorted(scan.owned())}
        ),
        *exposures.expired_certificates(
            {n for n, h in scan.hosts.items() if h["ips"]}, scan.last_expiry, scan.valid
        ),
        *cves,
    ]
    names = [
        Asset(
            kind="name",
            value=name,
            owner="company",
            evidence=[f"it is under {registrable(name)}"],
            names=[registrable(name)],
        )
        for name in sorted(scan.hosts)
        if name not in scan.domains
    ]
    # without the IP register, the networks of the company are not known
    if scan.no_register:
        scan.unknown |= {a.value for a in before if not a.names}
    current = [*scan.domains.values(), *scan.candidates(), *names, *addresses]
    now = datetime.now(timezone.utc)
    state.selectors = [
        Selector(
            kind="ip",
            value=a.value,
            derivation=", ".join(a.names),
            confidence=Confidence.PROBABLE,
        )
        for a in addresses
        if a.owner != "provider"
    ]
    state.findings = cast(list, findings)
    state.results = scan.results | cve_results
    state.assets = continue_inventory(before, current, scan.unknown, now)
    state.analysis_result = AnalysisResult(
        top_risks=_stolen_logins(findings, scan.owned())
        + _top_risks(findings, {a.value: a.names for a in addresses})
    )
    state.staff = staff
    return save_node(monitoring_node(state))
