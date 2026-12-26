"""Common Crawl presence check.

Common Crawl (commoncrawl.org) is a free, openly published crawl of the public
web - billions of pages captured every month. It is NOT a model and it does NOT
"train on" anyone. It is the *raw corpus* that most large-scale LLM training
sets (Google's C4, The Pile's web slice, and many others) are filtered and
deduplicated FROM. So if a person's website or public profile is in Common
Crawl, it means their content sits in the upstream pile that AI training data is
built out of.

HONEST FRAMING (important): a hit here means "your public pages are in the raw
web archive that training sets are derived from." It does NOT mean any specific
model memorized you, was trained on you, or can reproduce your content. We never
claim a model trained on or memorized the person - only that their content is in
the corpus that training data is sourced from.

How it works (no API key required):
  1. GET https://index.commoncrawl.org/collinfo.json - a JSON array of monthly
     index collections; each entry has "id" and "cdx-api". We use the newest.
  2. For each target, GET ``<cdx-api>?url=<target>&output=json&limit=50``.
     Bare domains are queried as ``<domain>/*`` to match every captured page.
     The response is JSON-Lines (one capture object per line), or empty / HTTP
     404 when nothing matched.
  3. Count captures per target and keep one sample url + timestamp as evidence.

Free, public, no authentication. The public CDX endpoint is often overloaded. A
target that can't be reached is reported as "errored" (could-not-check), never as
"absent", so the report never implies the person is out of the pile when the lookup
merely failed.

Opt-out paths surfaced in the report:
  - Spawning's "Do Not Train" registry (haveibeentrained.com / spawning.ai)
  - Adding an ``ai.txt`` (and robots rules) to the site to signal opt-out.
"""

from __future__ import annotations

import json
import time
from concurrent.futures import wait
from contextvars import copy_context
from typing import Literal

import httpx
import structlog
from pydantic import BaseModel

from eidolon.core.findings import Finding, Severity
from eidolon.sources._http import client
from eidolon.sources.base import Tool
from eidolon.utils import daemon_future

COLLINFO_URL = "https://index.commoncrawl.org/collinfo.json"

_PER_TARGET_LIMIT = 50

QueryStatus = Literal["matched", "absent", "error"]


class CommonCrawlInput(BaseModel):
    targets: list[str] = []


class MatchedProperty(BaseModel):
    target: str = ""
    capture_count: int = 0
    sample_url: str = ""


class CommonCrawlOutput(BaseModel):
    present: bool = False
    matched: list[MatchedProperty] = []
    total_captures: int = 0
    index_id: str = ""
    checked: int = 0


def _latest_index() -> tuple[str, str]:
    with client(
        timeout=httpx.Timeout(connect=5.0, read=20.0, write=20.0, pool=10.0)
    ) as http:
        resp = http.get(COLLINFO_URL)
    resp.raise_for_status()
    newest = resp.json()[0]
    return newest["id"], newest["cdx-api"]


def _query_target(
    cdx_api: str, target: str, log: structlog.stdlib.BoundLogger
) -> tuple[QueryStatus, MatchedProperty | None]:
    if "://" not in target and "/" not in target:
        query = f"{target}/*"
    elif target.endswith("*"):
        query = target
    else:
        query = f"{target}*"

    params = {"url": query, "output": "json", "limit": str(_PER_TARGET_LIMIT)}
    timeout = httpx.Timeout(connect=5.0, read=20.0, write=20.0, pool=10.0)
    try:
        with client(timeout=timeout) as http:
            resp = http.get(cdx_api, params=params)
        if resp.status_code == 404:
            return "absent", None
        resp.raise_for_status()
        captures = [json.loads(line) for line in resp.text.split("\n") if line.strip()]
    except (httpx.HTTPError, ValueError) as exc:
        log.warning("commoncrawl: no answer", error=type(exc).__name__)
        return "error", None
    if not captures:
        return "absent", None
    sample = captures[0].get("url") or ""
    return "matched", MatchedProperty(
        target=target, capture_count=len(captures), sample_url=sample
    )


class CommonCrawl(Tool[CommonCrawlInput, CommonCrawlOutput]):
    name = "commoncrawl"
    output_schema = CommonCrawlOutput
    timeout_s = 45
    vendor = "index.commoncrawl.org"

    def to_findings(self, out: CommonCrawlOutput) -> list[Finding]:
        if not out.present:
            return []
        return [
            Finding(
                kind="web_presence",
                dedup_key=f"cc:{m.target}",
                title=m.target,
                severity=Severity.LOW,
                payload={
                    "target": m.target,
                    "capture_count": m.capture_count,
                    "sample_url": m.sample_url,
                    "index_id": out.index_id,
                },
            )
            for m in out.matched
            if m.target
        ]

    def run_summary(self, out: CommonCrawlOutput) -> str:
        if not out.present:
            return ""
        return (
            f"present in the public web archive - "
            f"{len(out.matched)} property(ies), "
            f"{out.total_captures} page capture(s)"
        )

    def _run(
        self, inp: CommonCrawlInput, log: structlog.stdlib.BoundLogger
    ) -> CommonCrawlOutput:
        targets = inp.targets
        deadline = time.monotonic() + 0.9 * self.limit_s()
        index_id, cdx_api = _latest_index()
        log.info("commoncrawl: querying index", index_id=index_id, targets=len(targets))

        matched: list[MatchedProperty] = []
        errored: list[str] = []
        # one after the other, because the index has a rate limit
        for target in targets:
            query = daemon_future(
                copy_context().run, _query_target, cdx_api, target, log
            )
            wait([query], max(0, deadline - time.monotonic()))
            if not query.done():
                errored += targets[targets.index(target) :]
                break
            status, prop = query.result()
            if status == "matched" and prop is not None:
                matched.append(prop)
            elif status == "error":
                errored.append(target)

        if len(errored) == len(targets):
            raise RuntimeError("the index did not answer")
        notes = [f"{len(errored)} of {len(targets)} sites not checked"] * bool(errored)
        if any(m.capture_count == _PER_TARGET_LIMIT for m in matched):
            notes.append(f"it counts only {_PER_TARGET_LIMIT} saved pages of a site")
        self.incomplete = "; ".join(notes)
        total = sum(m.capture_count for m in matched)
        output = CommonCrawlOutput(
            present=bool(matched),
            matched=matched,
            total_captures=total,
            index_id=index_id,
            checked=len(targets) - len(errored),
        )
        log.info(
            "commoncrawl: ok",
            present=output.present,
            matched=len(matched),
            checked=output.checked,
            errored=len(errored),
            total_captures=total,
            index_id=index_id,
        )
        return output
