"""The Tool base class — a typed pydantic-in / pydantic-out contract.

Every tool declares:
  * ``name``           — also the fixture stem (tests/fixtures/<name>_response.json)
  * ``input_schema``   — pydantic model validating the input
  * ``output_schema``  — pydantic model the result is validated against
  * ``_run()``         — the actual work, returning an ``output_schema`` instance

``run(inp) -> output_schema`` is the clean public contract: import the class and
call it. It handles TEST_MODE fixtures and short-circuits to an empty output when
the tool isn't configured (``available()`` is False).

The pipeline wants an execution envelope (success/error/metadata), so nodes call
``run_to_result(tool, inp) -> ToolResult`` — the single boundary adapter that
turns the typed output into a ToolResult and never raises.
"""

from __future__ import annotations

import hashlib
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
from eidolon.core.egress import (
    bind_policy,
    enforce_pacing_for_run,
    resolve_policy,
    unbind_policy,
)
from eidolon.core.findings import Finding, Provenance
from eidolon.core.logging import get_logger
from eidolon.core.state import InputType, SourceResult, ToolResult
from eidolon.sources._http import contacted
from eidolon.utils import daemon_future, load_fixture

TIn = TypeVar("TIn", bound=BaseModel)
TOut = TypeVar("TOut", bound=BaseModel)

# Input-schema attributes that may hold the primary value, in priority order.
_VALUE_FIELDS = ("value", "email", "phone", "ip", "username", "target", "name", "query")


class SourceLocked(Exception):
    """No usable key. ``keys`` maps an env var to "missing" or "rejected"."""

    def __init__(self, keys: dict[str, str]) -> None:
        self.keys = keys
        super().__init__(
            "not checked - " + ", ".join(f"{k} is {why}" for k, why in keys.items())
        )


class Tool(ABC, Generic[TIn, TOut]):
    #: tool name — also the fixture stem (tests/fixtures/<name>_response.json)
    name: ClassVar[str]
    #: pydantic schema for the input
    input_schema: ClassVar[type[BaseModel]]
    #: pydantic schema the output is validated against
    output_schema: ClassVar[type[BaseModel]]
    #: default ToolResult.input_type; override _input_type() for dynamic cases
    input_type: ClassVar[InputType] = "email"
    #: env vars this tool needs to run (e.g. ["HIBP_API_KEY"]). Drives both the
    #: default availability check and the user-facing "skipped" message.
    requires: ClassVar[list[str]] = []
    #: vendor host for provenance (evidence chain). Single-vendor HTTP tools
    #: set it; "" for offline tools, subprocess tools, and composites that fan
    #: out across many vendors. Host only — never the full URL, so no target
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
        return min(self.timeout_s, float(config.get("PER_TOOL_TIMEOUT_S") or 120))

    def _settle(self, futures: Iterable[Future]) -> None:
        """Wait for the parts, but stop before the scan drops the whole source."""
        wait(futures, timeout=0.9 * self.limit_s())

    def missing_keys(self) -> dict[str, str]:
        return {k: "missing" for k in self.requires if not config.get(k)}

    def skip_reason(self) -> str:
        """Human-readable reason the tool was skipped (which keys are missing)."""
        missing = self.missing_keys()
        return str(SourceLocked(missing)) if missing else "not checked - not configured"

    @abstractmethod
    def _run(self, inp: TIn, log: structlog.stdlib.BoundLogger) -> TOut:
        """Do the work and return an ``output_schema`` instance. Raise on failure;
        ``run_to_result`` turns the exception into ToolResult(success=False)."""
        raise NotImplementedError

    def run(self, inp: TIn) -> TOut:
        log = get_logger(f"eidolon.sources.{self.name}").bind(tool=self.name)
        if config.is_test_mode():
            out = self.output_schema.model_validate(load_fixture(self.name))
            return out  # type: ignore[return-value]
        if not self.available():
            log.info("skipped — not configured")
            return self.output_schema()  # type: ignore[return-value]
        return self._run(inp, log)

    def _run_vendors(self, calls: "list[tuple[Tool, BaseModel]]") -> list[Any]:
        """A composite's vendor outputs, None for each vendor that gave nothing.
        Raises when no vendor ran, so the composite never reads as clean."""
        futures = [
            daemon_future(copy_context().run, run_to_result, vendor, inp)
            for vendor, inp in calls
        ]
        self._settle(futures)
        results = [
            f.result() if f.done() else _no_answer(vendor, inp)
            for f, (vendor, inp) in zip(futures, calls)
        ]
        for r in results:
            self.locked_keys.update(r.locked_keys)
        failed = [r.error or r.tool for r in results if r.status == "error"]
        partial = [(r.error or "").removeprefix("INCOMPLETE: ") for r in results]
        notes = [p for p, r in zip(partial, results) if p and r.status == "ok"]
        if failed:
            notes.append(f"failed: {', '.join(failed)}")
        self.incomplete = "; ".join(notes)
        if all(r.status == "skipped" for r in results):
            raise SourceLocked(self.locked_keys)
        if not any(r.status == "ok" for r in results):
            raise RuntimeError("the sites refused the search")
        return [
            vendor.output_schema.model_validate(r.data) if r.status == "ok" else None
            for (vendor, _), r in zip(calls, results)
        ]

    # ── overridable hooks (used by run_to_result for the envelope) ────────────

    def _input_type(self, inp: TIn) -> InputType:
        return self.input_type

    def _input_value(self, inp: TIn) -> str:
        for attr in _VALUE_FIELDS:
            v = getattr(inp, attr, None)
            if v:
                return str(v)
        return ""

    def to_findings(self, out: TOut) -> list[Finding]:
        """Map a typed output to findings about the target. Default: none.

        Override per source. Findings constructed here leave provenance at its
        default — ``collect()`` stamps it once at the boundary so every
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


def _no_answer(tool: Tool, inp: BaseModel) -> ToolResult:
    return ToolResult(
        success=False,
        status="error",
        tool=tool.name,
        input_type=tool._input_type(inp),
        input_value=tool._input_value(inp),
        timestamp=datetime.now(timezone.utc),
        data={},
        error=f"{tool.name} error: no answer in time",
    )


def _rejected_keys(tool: Tool, exc: Exception) -> dict[str, str]:
    """The keys the vendor refused (401, 402, 403), if ``exc`` says so."""
    if isinstance(exc, SourceLocked):
        return exc.keys
    status = getattr(
        getattr(exc, "response", None), "status_code", getattr(exc, "status_code", None)
    )
    return dict.fromkeys(tool.requires, "rejected") if status in (401, 402, 403) else {}


def run_to_result(tool: Tool[TIn, TOut], inp: TIn) -> ToolResult:
    """Run a tool and wrap its typed output in the pipeline's ToolResult envelope.
    Never raises — failures come back as ToolResult(success=False, ...)."""
    ts = datetime.now(timezone.utc)
    itype = tool._input_type(inp)
    ivalue = tool._input_value(inp)
    # "not configured" is a distinct, visible state — never let a missing key
    # masquerade as "ran and found nothing". (TEST_MODE always runs via fixtures.)
    if not config.is_test_mode() and not tool.available():
        return ToolResult(
            success=True,
            status="skipped",
            tool=tool.name,
            input_type=itype,
            input_value=ivalue,
            timestamp=ts,
            data={},
            error=tool.skip_reason(),
            locked_keys=tool.missing_keys(),
        )
    try:
        out = tool.run(inp)
        return ToolResult(
            success=True,
            status="ok",
            tool=tool.name,
            input_type=itype,
            input_value=ivalue,
            timestamp=ts,
            data=out.model_dump(),
            error=f"INCOMPLETE: {tool.incomplete}" if tool.incomplete else None,
            locked_keys=tool.locked_keys,
        )
    except Exception as exc:
        locked = _rejected_keys(tool, exc)
        if locked:
            return ToolResult(
                success=True,
                status="skipped",
                tool=tool.name,
                input_type=itype,
                input_value=ivalue,
                timestamp=ts,
                data={},
                error=str(SourceLocked(locked)),
                locked_keys=locked,
            )
        reason = config.scrub(str(exc))
        get_logger(f"eidolon.sources.{tool.name}").error("tool failed", error=reason)
        return ToolResult(
            success=False,
            status="error",
            tool=tool.name,
            input_type=itype,
            input_value=ivalue,
            timestamp=ts,
            data={},
            error=f"{tool.name} error: {reason}",
        )


def collect(tool: Tool[TIn, TOut], inp: TIn) -> SourceResult:
    """Run one source and map it into the Finding domain. Never raises.

    THE boundary where a tool run becomes findings (REFACTOR.2): runs the tool
    via ``run_to_result``, re-validates its typed output, maps it with
    ``to_findings``, and stamps ``Provenance`` on every finding — source,
    retrieved_at, status incl. skip reason, tool_version, source_host,
    latency_ms, response_sha256 (sha256 of the typed output, replayable), and
    egress_proxied (from the resolved OPSEC policy).

    A skipped or failed source emits no findings — the SourceResult carries
    the status and reason.
    """
    log = get_logger(f"eidolon.sources.{tool.name}").bind(tool=tool.name)

    # OPSEC.2: resolve and bind egress policy for this tool
    policy = resolve_policy(tool.name)
    policy_token = bind_policy(policy)

    # OPSEC.4: a policy that REQUIRES a proxy and has none means the tool cannot
    # egress compliantly. Return an honest "skipped" — never run it in the clear
    # and never let it read as a successful empty result.
    if policy.require_proxy and not policy.proxy:
        unbind_policy(policy_token)
        return SourceResult(
            name=tool.name,
            status="skipped",
            findings=[],
            detail="egress policy requires a proxy; none configured — skipped",
        )

    # OPSEC.2: enforce per-vendor pacing before the run
    enforce_pacing_for_run(tool.name)

    hosts: set[str] = set()
    hosts_token = contacted.set(hosts)
    t0 = time.monotonic()
    result = run_to_result(tool, inp)
    latency_ms = int((time.monotonic() - t0) * 1000)
    contacted.reset(hosts_token)

    # Restore previous policy context
    unbind_policy(policy_token)

    findings: list[Finding] = []
    response_sha256 = ""
    summary = ""
    if result.status == "ok":
        try:
            out = cast(TOut, tool.output_schema.model_validate(result.data))
            response_sha256 = hashlib.sha256(
                out.model_dump_json().encode("utf-8")
            ).hexdigest()
            findings = tool.to_findings(out)
            summary = tool.run_summary(out)
        except Exception as exc:  # mapping must never sink the envelope
            log.error("finding mapping failed", error=str(exc))
            result = result.model_copy(
                update={
                    "success": False,
                    "status": "error",
                    "data": {},
                    "error": f"{tool.name} mapping error: {exc}",
                }
            )
            findings = []

    # egress_proxied is True only when a proxy was configured for this tool
    egress_proxied = bool(policy.proxy)

    provenance = Provenance(
        source=tool.name,
        retrieved_at=result.timestamp,
        status=result.status,
        detail=result.error,
        tool_version=__version__,
        source_host=", ".join(sorted(hosts)) or tool.vendor,
        latency_ms=latency_ms,
        response_sha256=response_sha256,
        egress_proxied=egress_proxied,
    )
    for f in findings:
        f.provenance = provenance.model_copy()
        # Pivot lineage: the selector this finding came from (the email queried,
        # the username pivoted to). Answers "how did we get here" per finding.
        if not f.selector:
            f.selector = result.input_value
        # This source asserts the fact; merge unions these for corroboration.
        if tool.name not in f.sources:
            f.sources = [*f.sources, tool.name]

    return SourceResult(
        name=tool.name,
        status=result.status,
        findings=findings,
        detail=result.error,
        summary=summary,
        locked_keys=result.locked_keys,
        evidence=provenance,
    )
