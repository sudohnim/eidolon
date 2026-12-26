"""How the sources reach the network: proxy, pauses and User-Agent.

A context variable carries the policy of the source that runs, so that the HTTP
client and the child processes read the same one.
"""

import contextvars
import os
from dataclasses import dataclass

from eidolon import __version__, config


@dataclass(frozen=True)
class EgressPolicy:
    """Network egress policy for a single tool/vendor."""

    proxy: str | None = None
    min_interval_s: float = 0.0
    jitter_s: float = 0.0
    user_agent: str = f"eidolon/{__version__}"
    require_proxy: bool = False


# ContextVar carrying the active policy for the current tool invocation.
_active_policy: contextvars.ContextVar[EgressPolicy | None] = contextvars.ContextVar(
    "eidolon_active_egress_policy", default=None
)


# Module-level lock and last-call map for per-vendor pacing (process-global).
import threading  # noqa: E402

_pacing_lock = threading.Lock()
_last_call_ts: dict[str, float] = {}


def _parse_pacing(value: str) -> tuple[float, float]:
    """Parse pacing string like '1.5' or '1.5,0.3' -> (min_interval_s, jitter_s)."""
    parts = [p.strip() for p in value.split(",") if p.strip()]
    if not parts:
        return (0.0, 0.0)
    try:
        min_interval = float(parts[0])
    except ValueError:
        min_interval = 0.0
    try:
        jitter = float(parts[1]) if len(parts) > 1 else 0.0
    except ValueError:
        jitter = 0.0
    return (min_interval, jitter)


def resolve_policy(source: str) -> EgressPolicy:
    """The policy of a source: its own variables first, then the general ones."""
    min_interval, jitter = _parse_pacing(config.get("EIDOLON_PACING", source))
    return EgressPolicy(
        proxy=config.get("EIDOLON_PROXY", source) or None,
        min_interval_s=min_interval,
        jitter_s=jitter,
        user_agent=config.get("EIDOLON_USER_AGENT", source),
        require_proxy=config.is_on("EIDOLON_REQUIRE_PROXY", source),
    )


def get_active_policy() -> EgressPolicy | None:
    """Get the currently bound policy (for HTTP/subprocess helpers)."""
    return _active_policy.get()


def bind_policy(policy: EgressPolicy) -> contextvars.Token:
    """Bind a policy for the current context (used by collect boundary)."""
    return _active_policy.set(policy)


def unbind_policy(token: contextvars.Token) -> None:
    """Restore previous policy."""
    _active_policy.reset(token)


def _enforce_pacing(tool_name: str, policy: EgressPolicy) -> None:
    """Enforce per-vendor pacing (process-global, thread-safe)."""
    if policy.min_interval_s <= 0 and policy.jitter_s <= 0:
        return

    import random
    import time

    key = tool_name.upper()
    wait = policy.min_interval_s + random.uniform(0, policy.jitter_s)
    with _pacing_lock:
        # take the next free time, and wait for it without the lock
        now = time.monotonic()
        last = _last_call_ts.get(key)
        start = _last_call_ts[key] = now if last is None else max(now, last + wait)
    if start > now:
        time.sleep(start - now)


def enforce_pacing_for_run(tool_name: str) -> None:
    """Call at the start of a tool run to enforce pacing against the active policy."""
    policy = get_active_policy()
    if policy:
        _enforce_pacing(tool_name, policy)


#: what a program needs to start; it must not see a key
_CHILD_VARIABLES = ("PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "TZ", "SSL_CERT_FILE")


def subprocess_env(**own: str) -> dict[str, str]:
    """The variables of a child process: the common ones, its own, and the proxy."""
    env = {k: os.environ[k] for k in _CHILD_VARIABLES if k in os.environ} | own
    policy = get_active_policy()
    if policy and policy.proxy:
        env |= dict.fromkeys(("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"), policy.proxy)
    return env
