"""Personal websites at the target's name, such as janedoe.com. Free, no key.

A page counts only when its title or its first words show the name, because
an expired domain often shows advertising.
"""

from __future__ import annotations

import html
import ipaddress
import re
from contextvars import copy_context

import httpx
import structlog
from pydantic import BaseModel

from eidolon.core.findings import Account, Confidence, Finding, Severity
from eidolon.sources._http import client
from eidolon.sources.base import Tool
from eidolon.sources.broker_scan import _STATE_ABBREVS
from eidolon.sources.name_search import NameSearchInput, _is_near
from eidolon.sources.ny_corporations import _words
from eidolon.utils import daemon_future, given_names

_ENDINGS = "com net org info me io dev co app xyz us".split()
_MAX_BYTES = 3_000_000
#: the start of a page, where a personal site introduces its owner
_FIRST_WORDS = 100


class WebsitesInput(NameSearchInput):
    pass


class Website(BaseModel):
    url: str
    title: str = ""
    description: str = ""
    emails: list[str] = []
    phones: list[str] = []
    text: str = ""
    #: a US state on the page, when the page does not name the target's place
    elsewhere: str = ""


class WebsitesOutput(BaseModel):
    checked: int = 0
    websites: list[Website] = []


def _domains(name: str) -> list[str]:
    words = _words(name)
    if len(words) < 2:
        return []
    first, last = words[0], words[-1]
    names = [first + last, f"{first}-{last}"]
    return [f"{n}.{end}" for end in _ENDINGS for n in names] + [f"{names[0]}.github.io"]


def _shows(name: str, text: str) -> bool:
    words = _words(name)
    forms = "|".join(given_names(words[0]))
    return bool(
        re.search(rf"\b({forms}) (\w+ )?{words[-1]}s?\b", " ".join(_words(text)))
    )


def _elsewhere(inp: WebsitesInput, text: str) -> str:
    if not (inp.city or inp.state) or _is_near(text, inp):
        return ""
    names = "|".join(_STATE_ABBREVS)
    found = re.search(rf"\b({names})\b", text, re.I)
    return found[0] if found else ""


def _public_host(request: httpx.Request) -> None:
    """A stranger's page must not send the scan to the local network."""
    host = request.url.host
    try:
        local = not ipaddress.ip_address(host).is_global
    except ValueError:
        local = "." not in host or host.endswith((".local", ".localhost", ".internal"))
    if local:
        raise httpx.RequestError("the page points to a local address", request=request)


def _read(domain: str) -> tuple[str, str]:
    """(final address, HTML), or empty when no website answers."""
    timeout = httpx.Timeout(8.0, connect=4.0)
    with client(timeout=timeout, follow_redirects=True) as http:
        http.event_hooks["request"].append(_public_host)
        for scheme in ("https", "http"):
            try:
                with http.stream("GET", f"{scheme}://{domain}") as resp:
                    if resp.status_code != 200:
                        return "", ""
                    body = b""
                    for chunk in resp.iter_bytes():
                        body += chunk
                        if len(body) > _MAX_BYTES:
                            break
                    charset = resp.charset_encoding or "utf-8"
                    return str(resp.url), body.decode(charset, "replace")
            except (httpx.HTTPError, LookupError):
                continue
    return "", ""


def _parse(url: str, page: str) -> Website:
    # an image inside the page can be longer than all the text
    page = re.sub(r"data:[\w/+.-]+;base64,[\w+/=]+", "", page)

    def first(pattern: str) -> str:
        found = re.search(pattern, page, re.S | re.I)
        return " ".join(html.unescape(found[1]).split())[:200] if found else ""

    body = re.sub(r"<(script|style)\b.*?</\1>|<!--.*?-->", " ", page, flags=re.S | re.I)
    text = " ".join(html.unescape(re.sub(r"<[^>]*(>|$)", " ", body)).split())
    mails = re.findall(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", html.unescape(body))
    phones = re.findall(r"(?<!\d)\(?\d{3}\)?[-. ]\d{3}[-. ]\d{4}(?!\d)", text)
    return Website(
        url=url,
        title=first(r"<title[^>]*>(.*?)</title>"),
        description=first(r'<meta[^>]*name="description"[^>]*content="([^"]*)"'),
        emails=list(dict.fromkeys(m.lower() for m in mails))[:5],
        phones=list(dict.fromkeys(phones))[:5],
        text=text[:5000],
    )


class Websites(Tool[WebsitesInput, WebsitesOutput]):
    name = "websites"
    input_type = "name"
    input_schema = WebsitesInput
    output_schema = WebsitesOutput
    #: each candidate has its own host
    vendor = ""

    def to_findings(self, out: WebsitesOutput) -> list[Finding]:
        findings: list[Finding] = []
        for w in out.websites:
            shown = {
                "fullname": w.title,
                "bio": w.description,
                "emails": ", ".join(w.emails),
                "phones": ", ".join(w.phones),
                "page": w.text,
            }
            findings.append(
                Account(
                    dedup_key=f"account:{w.url.lower()}",
                    title="Website",
                    severity=Severity.LOW,
                    # a person with the same name can own it
                    confidence=(
                        Confidence.UNVERIFIED if w.elsewhere else Confidence.POSSIBLE
                    ),
                    platform="Website",
                    url=w.url,
                    payload={
                        "profile": {k: v for k, v in shown.items() if v},
                        **({"other_person": w.elsewhere} if w.elsewhere else {}),
                    },
                )
            )
        return findings

    def run_summary(self, out: WebsitesOutput) -> str:
        return f"{len(out.websites)} websites show this name, {out.checked} tried"

    def _run(
        self, inp: WebsitesInput, log: structlog.stdlib.BoundLogger
    ) -> WebsitesOutput:
        domains = _domains(inp.name)
        futures = [daemon_future(copy_context().run, _read, d) for d in domains]
        found: dict[str, Website] = {}
        for future in futures:
            url, page = future.result()
            if not url:
                continue
            site = _parse(url, page)
            start = " ".join(site.text.split()[:_FIRST_WORDS])
            if _shows(inp.name, f"{site.title} | {site.description} | {start}"):
                # several domains can lead to one website
                site.elsewhere = _elsewhere(inp, site.text)
                found.setdefault(httpx.URL(url).host.removeprefix("www."), site)
        log.info("ok", checked=len(domains), found=len(found))
        return WebsitesOutput(checked=len(domains), websites=list(found.values()))
