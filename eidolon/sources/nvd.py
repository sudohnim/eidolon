"""NVD: the CVEs of one product version.

NVD gives no version rule to most new CVEs, so a lookup by version misses them.
For those, this source checks the version range from the CVE.org record, which
NVD returns as ``affected``.
"""

from __future__ import annotations

import re
import threading
import time
from collections.abc import Iterator
from urllib.parse import unquote

import httpx
import structlog
from pydantic import BaseModel

from eidolon import config
from eidolon.core.findings import Finding, Severity, Vulnerability
from eidolon.sources._http import client
from eidolon.sources.base import SourceLocked, Tool

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CPE_URL = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
PAGE_SIZE = 2000

_METRICS = ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2")
_FILLER = {"open", "source"}
_PRERELEASE = {"alpha", "beta", "rc", "pre", "dev", "snapshot"}

_pause_lock = threading.Lock()
_last_request = 0.0


class CveMatch(BaseModel):
    cve_id: str
    cvss: float | None = None
    severity: Severity = Severity.INFO
    #: in CISA's list of vulnerabilities that attackers use now
    exploited: bool = False
    summary: str = ""

    def to_finding(self, product: str = "") -> Vulnerability:
        return Vulnerability(
            dedup_key=f"cve:{self.cve_id}:{product}",
            title=f"{self.cve_id} {product}".strip(),
            severity=self.severity,
            cve_id=self.cve_id,
            product=product,
            cvss=self.cvss,
            exploited=self.exploited,
            summary=self.summary,
        )


class NvdInput(BaseModel):
    #: CPE 2.2 URI, e.g. "cpe:/a:apache:http_server:2.4.7"
    cpe: str


class NvdOutput(BaseModel):
    product: str = ""
    cves: list[CveMatch] = []
    #: CVEs that name the product but give no usable version range
    unclear: list[str] = []


def cpe_parts(cpe: str) -> tuple[str, str, str]:
    """(vendor, product, version); the version is "" when unknown."""
    parts = [unquote(p) for p in cpe.removeprefix("cpe:/").split(":")]
    _, vendor, product, version = (parts + [""] * 4)[:4]
    return vendor, product, "" if version in ("*", "-") else version


def product_label(cpe: str) -> str:
    return " ".join(filter(None, cpe_parts(cpe)))


def _cpe_name(cpe: str) -> str:
    """The CPE 2.3 name that NVD expects."""
    parts = [unquote(p) for p in cpe.removeprefix("cpe:/").split(":")]
    escaped = [re.sub(r"([^\w.\-])", r"\\\1", p) or "*" for p in parts]
    return ":".join(["cpe:2.3", *(escaped + ["*"] * 11)[:11]])


def _words(text: str) -> set[str]:
    return set(re.findall(r"[a-z0-9]+", text.lower())) - _FILLER


def _version_key(version: str) -> tuple | None:
    """A sortable key: 1.0rc1 < 1.0 < 1.0p1 < 1.0.1. None if not a version."""
    m = re.fullmatch(r"v?(\d+(?:\.\d+)*)(.*)", version.strip().lower())
    if not m:
        return None
    release = [int(n) for n in m[1].split(".")]
    while release and release[-1] == 0:
        release.pop()
    rest = [
        (3, int(t), "") if t.isdigit() else (0 if t in _PRERELEASE else 2, 0, t)
        for t in re.findall(r"\d+|[a-z]+", m[2])
    ]
    return tuple(release), (*rest, (1, 0, ""))


def _compare(version: str, op: str, bound: str) -> bool | None:
    if not re.search(r"p\d+$", bound):
        version = re.sub(r"p\d+$", "", version)
    a, b = _version_key(version), _version_key(bound.replace("*", "99999"))
    if a is None or b is None:
        return None
    return {"<": a < b, "<=": a <= b, ">": a > b, ">=": a >= b, "=": a == b}[op]


def _in_range(rule: dict, version: str) -> bool | None:
    """Whether a CVE.org version rule covers ``version``; None if unclear."""
    start = str(rule.get("version") or "")
    checks = re.findall(r"(<=|>=|<|>|=)\s*([^\s,<>=]+)", start)
    if not checks:
        upper = [("<", rule.get("lessThan")), ("<=", rule.get("lessThanOrEqual"))]
        checks = [(op, str(v)) for op, v in upper if v and v != "*"]
        if start == "*":
            start = "0"
        checks.append((">=" if checks or rule.get("lessThan") else "=", start))
    results = [_compare(version, op, bound) for op, bound in checks]
    if False in results:
        return False
    return None if None in results else True


def _is_affected(entry: dict, version: str) -> bool | None:
    """The CVE.org verdict for one product entry; None if unclear."""
    unclear = False
    for rule in entry.get("versions") or []:
        if rule.get("versionType") == "git":
            continue
        hit = _in_range(rule, version)
        if hit:
            return rule.get("status") == "affected"
        unclear = unclear or hit is None
    return None if unclear else entry.get("defaultStatus") == "affected"


def _names_product(entry: dict, vendor: str, product: str) -> bool:
    if any(f":{vendor}:{product}:" in cpe for cpe in entry.get("cpes") or []):
        return True
    ignore = _words(vendor) - _words(product)
    return _words(str(entry.get("product") or "")) - ignore == _words(product)


def _to_match(cve: dict) -> CveMatch:
    metrics = cve.get("metrics") or {}
    ranked = [m for name in _METRICS for m in metrics.get(name) or []]
    data = ranked[0]["cvssData"] if ranked else {}
    level = data.get("baseSeverity") or (
        ranked[0].get("baseSeverity") if ranked else ""
    )
    return CveMatch(
        cve_id=cve["id"],
        cvss=data.get("baseScore"),
        severity=to_severity(level),
        exploited="cisaExploitAdd" in cve,
        summary=english(cve.get("descriptions")),
    )


def to_severity(level: str | None) -> Severity:
    try:
        return Severity((level or "").lower())
    except ValueError:
        return Severity.INFO


def english(descriptions: list[dict] | None) -> str:
    texts = [d["value"] for d in descriptions or [] if d["lang"].startswith("en")]
    return " ".join(texts[0].split()) if texts else ""


class Nvd(Tool[NvdInput, NvdOutput]):
    name = "nvd"
    input_type = "org"
    input_schema = NvdInput
    output_schema = NvdOutput
    vendor = "services.nvd.nist.gov"

    def _input_value(self, inp: NvdInput) -> str:
        return product_label(inp.cpe)

    def to_findings(self, out: NvdOutput) -> list[Finding]:
        return [c.to_finding(out.product) for c in out.cves]

    def run_summary(self, out: NvdOutput) -> str:
        unclear = f", {len(out.unclear)} without a clear version" if out.unclear else ""
        return f"{len(out.cves)} possible CVEs{unclear}"

    def _get(
        self, http: httpx.Client, params: dict[str, str | int], url: str = NVD_URL
    ) -> dict:
        """One request, inside NVD's limit of 5 (50 with a key) per 30 seconds."""
        global _last_request
        key = config.get("NVD_API_KEY")
        with _pause_lock:
            wait = _last_request + (0.6 if key else 6.0) - time.monotonic()
            if _last_request and wait > 0:
                time.sleep(wait)
            _last_request = time.monotonic()
        resp = http.get(url, params=params, headers={"apiKey": key} if key else {})
        if "apikey" in resp.headers.get("message", "").lower():
            raise SourceLocked({"NVD_API_KEY": "rejected"})
        resp.raise_for_status()
        return resp.json()

    def _search(self, http: httpx.Client, params: dict) -> Iterator[dict]:
        start, total = 0, 1
        while start < total:
            page = self._get(
                http, {**params, "startIndex": start, "resultsPerPage": PAGE_SIZE}
            )
            total = page["totalResults"]
            start += PAGE_SIZE
            for item in page["vulnerabilities"]:
                yield item["cve"]

    def _renamed(self, http: httpx.Client, cpe: str) -> list[str]:
        """The names NVD uses now for a product whose vendor name changed."""
        old = _cpe_name(cpe).split(":")
        match = ":".join([*old[:3], "*", *old[4:6]])
        page = self._get(http, {"cpeMatchString": match}, CPE_URL)
        names = [
            p["cpe"]["cpeName"] for p in page["products"] if not p["cpe"]["deprecated"]
        ]
        return [n for n in names if n.split(":")[4:] == old[4:] and n.split(":") != old]

    def _run(self, inp: NvdInput, log: structlog.stdlib.BoundLogger) -> NvdOutput:
        vendor, product, version = cpe_parts(inp.cpe)
        if not version:
            raise ValueError("a CVE lookup needs a product version")
        words = product.replace("_", " ")
        keyword = f"{vendor} {words}" if " " in words else words
        timeout = httpx.Timeout(60.0, connect=5.0)
        with client(timeout=timeout) as http:
            by_version = {"cpeName": _cpe_name(inp.cpe), "isVulnerable": ""}
            found = {c["id"]: _to_match(c) for c in self._search(http, by_version)}
            for name in [] if found else self._renamed(http, inp.cpe):
                by_version["cpeName"] = name
                found |= {c["id"]: _to_match(c) for c in self._search(http, by_version)}
            unclear = []
            by_name = {"keywordSearch": keyword.replace("_", " "), "noRejected": ""}
            for cve in self._search(http, by_name):
                if "configurations" in cve or cve["id"] in found:
                    continue
                verdicts = [
                    _is_affected(entry, version)
                    for source in cve.get("affected") or []
                    for entry in source["affectedData"]
                    if _names_product(entry, vendor, product)
                ]
                if True in verdicts:
                    found[cve["id"]] = _to_match(cve)
                elif None in verdicts:
                    unclear.append(cve["id"])
        log.info("ok", cves=len(found))
        return NvdOutput(
            product=product_label(inp.cpe), cves=list(found.values()), unclear=unclear
        )
