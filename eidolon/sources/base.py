"""The base class of a source: a typed input gives a typed output.

A source has a ``name`` (also the name of its test fixture), an ``output_schema``
and ``_run()``. ``collect()`` runs it and makes findings.
"""

from __future__ import annotations

import hashlib
import re
import time
from abc import ABC, abstractmethod
from collections.abc import Iterable
from concurrent.futures import Future, wait
from contextvars import copy_context
from datetime import datetime, timezone
from typing import Any, ClassVar, Generic, TypeVar, cast

import structlog
from pydantic import BaseModel

from eidolon import __version__, config
from eidolon.core.cancel import check
from eidolon.core.egress import (
    bind_policy,
    enforce_pacing_for_run,
    resolve_policy,
    unbind_policy,
)
from eidolon.core.findings import Finding, Provenance
from eidolon.core.logging import get_logger
from eidolon.core.state import SourceResult
from eidolon.sources._http import contacted
from eidolon.utils import daemon_future, load_fixture

TIn = TypeVar("TIn", bound=BaseModel)
TOut = TypeVar("TOut", bound=BaseModel)


class NotSearched(Exception):
    """The source sent nothing. The text says what it needs."""


class SourceLocked(NotSearched):
    """No usable key. ``keys`` maps an env var to "missing" or "rejected"."""

    def __init__(self, keys: dict[str, str]) -> None:
        self.keys = keys
        super().__init__(", ".join(f"{k} is {why}" for k, why in keys.items()))


class Tool(ABC, Generic[TIn, TOut]):
    #: tool name - also the fixture stem (tests/fixtures/<name>_response.json)
    name: ClassVar[str]
    #: pydantic schema the output is validated against
    output_schema: ClassVar[type[BaseModel]]
    #: env vars this tool needs to run (e.g. ["HIBP_API_KEY"]). Drives both the
    #: default availability check and the user-facing "skipped" message.
    requires: ClassVar[list[str]] = []
    #: vendor host for provenance (evidence chain). Single-vendor HTTP tools
    #: set it; "" for offline tools, subprocess tools, and composites that fan
    #: out across many vendors. Host only - never the full URL, so no target
    #: value ever leaks into evidence.
    vendor: ClassVar[str] = ""
    #: seconds that a scan waits for this source
    timeout_s: ClassVar[float] = 120

    def __init__(self) -> None:
        #: keys that locked this run or one of its vendors
        self.locked_keys: dict[str, str] = {}
        #: why an "ok" run is partial, e.g. "12 sites did not answer"
        self.incomplete = ""

    def available(self) -> bool:
        """Whether the tool is configured to run. Default: every var in
        ``requires`` is set. Override for custom logic (e.g. multiple keys)."""
        return all(config.get(k) for k in self.requires)

    def limit_s(self) -> float:
        return min(self.timeout_s, float(config.get("PER_TOOL_TIMEOUT_S")))

    def _settle(self, futures: Iterable[Future]) -> None:
        """Wait for the parts, but stop before the scan drops the whole source."""
        wait(futures, timeout=0.9 * self.limit_s())

    def _note_missing(self, total: int, read: int, things: str) -> None:
        """Say how many results the answer leaves out."""
        if total > read:
            self.incomplete = f"{total - read} more {things}, not read"

    def missing_keys(self) -> dict[str, str]:
        return {k: "missing" for k in self.requires if not config.get(k)}

    def skip_reason(self) -> str:
        """Human-readable reason the tool was skipped (which keys are missing)."""
        missing = self.missing_keys()
        return f"not checked - {SourceLocked(missing) if missing else 'not configured'}"

    @abstractmethod
    def _run(self, inp: TIn, log: structlog.stdlib.BoundLogger) -> TOut:
        """Do the work and return an ``output_schema`` instance. Raise on failure."""
        raise NotImplementedError

    def check(self, inp: TIn) -> None:
        """Raise NotSearched if the input is not enough for this source."""

    def run(self, inp: TIn) -> TOut:
        log = get_logger(f"eidolon.sources.{self.name}").bind(tool=self.name)
        if config.is_test_mode():
            out = self.output_schema.model_validate(load_fixture(self.name))
            return out  # type: ignore[return-value]
        return self._run(inp, log)

    def _run_vendors(self, calls: "list[tuple[Tool, BaseModel]]") -> list[Any]:
        """A composite's vendor outputs, None for each vendor that gave nothing.
        Raises when no vendor ran, so the composite never reads as clean."""
        futures = [
            daemon_future(copy_context().run, ask, vendor, inp) for vendor, inp in calls
        ]
        self._settle(futures)
        results = [
            f.result() if f.done() else _failed(vendor, "no answer in time")
            for f, (vendor, _) in zip(futures, calls)
        ]
        for r in results:
            self.locked_keys.update(r.locked_keys)
        failed = [r.detail or r.name for r in results if r.status == "error"]
        partial = [
            re.sub("^(INCOMPLETE: |not checked - )", "", r.detail or "")
            for r in results
        ]
        notes = [p for p, r in zip(partial, results) if p and r.status == "ok"]
        if failed:
            notes.append(f"failed: {', '.join(failed)}")
        self.incomplete = "; ".join(notes)
        if all(r.status == "skipped" for r in results):
            if self.locked_keys:
                raise SourceLocked(self.locked_keys)
            raise NotSearched("; ".join(dict.fromkeys(partial)))
        if not any(r.status == "ok" for r in results):
            raise RuntimeError("the sites refused the search")
        return [r.output for r in results]

    def _input_value(self, inp: TIn) -> str:
        """What the source searches for: the first field with a value."""
        value = next((v for v in inp.model_dump().values() if v), "")
        return ", ".join(value) if isinstance(value, list) else str(value)

    def to_findings(self, out: TOut) -> list[Finding]:
        """Map a typed output to findings about the target. Default: none.

        Override per source. Findings constructed here leave provenance at its
        default - ``collect()`` stamps it once at the boundary so every
        downstream consumer trusts a single provenance home.
        """
        return []

    def run_summary(self, out: TOut) -> str:
        """One-line account of this run, e.g. "3 breaches" or
        "4 profiles / 3155 platforms".

        Facts about the CHECK (how many platforms were probed, the exposure
        score) are not facts about the target, so they ride the SourceResult
        envelope instead of becoming findings. Rendered by the report's
        coverage section verbatim. Empty string = nothing worth a row.
        """
        return ""


def _failed(tool: Tool, reason: str) -> SourceResult:
    detail = f"{tool.name} error: {reason}"
    return SourceResult(name=tool.name, status="error", detail=detail)


def _rejected_keys(tool: Tool, exc: Exception) -> dict[str, str]:
    """The keys the vendor refused (401, 402, 403), if ``exc`` says so."""
    if isinstance(exc, SourceLocked):
        return exc.keys
    status = getattr(
        getattr(exc, "response", None), "status_code", getattr(exc, "status_code", None)
    )
    return dict.fromkeys(tool.requires, "rejected") if status in (401, 402, 403) else {}


def ask(tool: Tool[TIn, TOut], inp: TIn) -> SourceResult:
    """Run a source and keep its typed output. It never raises."""
    # a source without its key is not a source that found nothing
    if not config.is_test_mode() and not tool.available():
        return SourceResult(
            name=tool.name,
            status="skipped",
            detail=tool.skip_reason(),
            locked_keys=tool.missing_keys(),
        )
    try:
        tool.check(inp)
        output = tool.run(inp)
    except Exception as exc:
        if locked := _rejected_keys(tool, exc):
            exc = SourceLocked(locked)
        if isinstance(exc, NotSearched):
            return SourceResult(
                name=tool.name,
                status="skipped",
                detail=f"not checked - {exc}",
                locked_keys=locked,
            )
        reason = config.scrub(str(exc))
        get_logger(f"eidolon.sources.{tool.name}").error("tool failed", error=reason)
        return _failed(tool, reason)
    return SourceResult(
        name=tool.name,
        detail=f"INCOMPLETE: {tool.incomplete}" if tool.incomplete else None,
        locked_keys=tool.locked_keys,
        output=output,
    )


def collect(tool: Tool[TIn, TOut], inp: TIn) -> SourceResult:
    """Run one source and give its findings. It raises only if the scan is cancelled."""
    check()
    policy = resolve_policy(tool.name)
    if policy.require_proxy and not policy.proxy:
        return SourceResult(
            name=tool.name,
            status="skipped",
            detail="egress policy requires a proxy; none is configured",
        )

    policy_token = bind_policy(policy)
    enforce_pacing_for_run(tool.name)
    hosts: set[str] = set()
    hosts_token = contacted.set(hosts)
    retrieved_at = datetime.now(timezone.utc)
    t0 = time.monotonic()
    result = ask(tool, inp)
    latency_ms = int((time.monotonic() - t0) * 1000)
    contacted.reset(hosts_token)
    unbind_policy(policy_token)

    findings: list[Finding] = []
    response_sha256 = ""
    if result.output:
        out = cast(TOut, result.output)
        try:
            response_sha256 = hashlib.sha256(
                out.model_dump_json().encode("utf-8")
            ).hexdigest()
            findings = tool.to_findings(out)
            result.summary = tool.run_summary(out)
        except Exception as exc:  # mapping must never sink the envelope
            log = get_logger(f"eidolon.sources.{tool.name}")
            log.error("finding mapping failed", error=type(exc).__name__)
            findings = []
            result = _failed(tool, f"mapping: {exc}")
        result.output = None

    evidence = Provenance(
        source=tool.name,
        retrieved_at=retrieved_at,
        status=result.status,
        detail=result.detail,
        tool_version=__version__,
        source_host=", ".join(sorted(hosts)) or tool.vendor,
        latency_ms=latency_ms,
        response_sha256=response_sha256,
        egress_proxied=bool(policy.proxy),
    )
    for f in findings:
        f.provenance = evidence.model_copy()
        # the identifier that led to this finding
        if not f.selector:
            f.selector = tool._input_value(inp)
        # This source asserts the fact; merge unions these for corroboration.
        if tool.name not in f.sources:
            f.sources = [*f.sources, tool.name]
    return result.model_copy(update={"findings": findings, "evidence": evidence})
