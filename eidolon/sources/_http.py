"""The HTTP client of all sources.

It follows the egress policy (proxy, User-Agent), ignores proxies from the
environment, has time limits, and tries again after 429 and 5xx answers.
"""

from __future__ import annotations

import email.utils
import ipaddress
import random
import re
import socket
import ssl
import time
from contextvars import ContextVar
from datetime import datetime, timezone
from functools import cache

import anyio
import httpx

from eidolon.core.egress import EgressPolicy, get_active_policy, resolve_policy

# Transient statuses worth retrying. 4xx other than 429 are the caller's fault
# and never retried; 429/5xx-ish are transient.
_RETRY_STATUS = frozenset({429, 500, 502, 503, 504})
_MAX_RETRIES = 3
_BACKOFF_BASE = 0.5  # seconds
_BACKOFF_CAP = 8.0
_JITTER = 0.3
#: a longer pause is for the user: the answer goes back as it is
_LONGEST_WAIT = 15.0

#: the hosts that the current source sent a request to, for the evidence
contacted: ContextVar[set[str] | None] = ContextVar("contacted", default=None)


def _note_host(request: httpx.Request) -> None:
    hosts = contacted.get()
    if hosts is not None:
        hosts.add(request.url.host)


def _default_timeout() -> httpx.Timeout:
    # connect=5s, read=30s, write=30s, pool=10s
    return httpx.Timeout(connect=5.0, read=30.0, write=30.0, pool=10.0)


def _retry_after_seconds(response: httpx.Response) -> float | None:
    """Parse a Retry-After header (delta-seconds or an HTTP date)."""
    raw = response.headers.get("retry-after", "").strip()
    if re.fullmatch(r"\d+(\.\d+)?", raw):
        return float(raw)
    try:
        when = email.utils.parsedate_to_datetime(raw)
    except ValueError:
        return None
    # "-0000" gives a time without a zone
    when = when if when.tzinfo else when.replace(tzinfo=timezone.utc)
    return max(0.0, (when - datetime.now(timezone.utc)).total_seconds())


def _asks_for_a_long_wait(response: httpx.Response) -> bool:
    """An hourly limit does not end in the seconds that a retry waits."""
    return (_retry_after_seconds(response) or 0) > _LONGEST_WAIT


def _backoff_delay(attempt: int, response: httpx.Response | None) -> float:
    """Retry-After wins; else exponential backoff (base·2^attempt) + jitter, capped."""
    if response is not None:
        ra = _retry_after_seconds(response)
        if ra is not None:
            return ra
    delay = min(_BACKOFF_BASE * (2**attempt), _BACKOFF_CAP)
    return delay + random.uniform(0, _JITTER)


def _can_retry(request: httpx.Request, attempt: int, limit: int) -> bool:
    """A dropped connection is safe to repeat only when the request reads."""
    return request.method in ("GET", "HEAD") and attempt < limit


class _RetryTransport(httpx.BaseTransport):
    """Sync transport that retries transient responses with backoff.

    ``proxy`` is stored for introspection (httpx doesn't expose the resolved
    proxy publicly, and it now lives on the transport rather than the Client)."""

    def __init__(
        self,
        inner: httpx.BaseTransport,
        max_retries: int = _MAX_RETRIES,
        proxy: str | None = None,
        shared: bool = False,
    ):
        self._inner = inner
        self._max_retries = max_retries
        self.proxy = proxy
        self._shared = shared

    def close(self) -> None:
        if not self._shared:
            self._inner.close()

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        _note_host(request)
        for attempt in range(self._max_retries + 1):
            try:
                response = self._inner.handle_request(request)
            except httpx.RemoteProtocolError:
                if not _can_retry(request, attempt, self._max_retries):
                    raise
                time.sleep(_backoff_delay(attempt, None))
                continue
            if (
                response.status_code not in _RETRY_STATUS
                or attempt == self._max_retries
                or _asks_for_a_long_wait(response)
            ):
                break
            # Drain the discarded response before retrying (httpx contract).
            response.read()
            response.close()
            time.sleep(_backoff_delay(attempt, response))
        return response


class _AsyncRetryTransport(httpx.AsyncBaseTransport):
    """Async variant of `_RetryTransport`."""

    def __init__(
        self,
        inner: httpx.AsyncBaseTransport,
        max_retries: int = _MAX_RETRIES,
        proxy: str | None = None,
    ):
        self._inner = inner
        self._max_retries = max_retries
        self.proxy = proxy

    async def aclose(self) -> None:
        await self._inner.aclose()

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        _note_host(request)
        for attempt in range(self._max_retries + 1):
            try:
                response = await self._inner.handle_async_request(request)
            except httpx.RemoteProtocolError:
                if not _can_retry(request, attempt, self._max_retries):
                    raise
                await anyio.sleep(_backoff_delay(attempt, None))
                continue
            if (
                response.status_code not in _RETRY_STATUS
                or attempt == self._max_retries
                or _asks_for_a_long_wait(response)
            ):
                break
            await response.aread()
            await response.aclose()
            await anyio.sleep(_backoff_delay(attempt, response))
        return response


def _public_address(host: str) -> str:
    """An address of the host. Raises if one of them is in a private network."""
    try:
        found = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError) as exc:
        raise httpx.ConnectError(f"no address for {host}") from exc
    addresses = [ipaddress.ip_address(str(info[4][0])) for info in found]
    if not all(a.is_global and not a.is_multicast for a in addresses):
        raise httpx.ConnectError(f"{host} is in a private network")
    return str(min(addresses, key=lambda a: a.version))


class _PublicOnly(httpx.BaseTransport):
    """Connect to the address that was checked, so that a second DNS answer cannot
    lead to the local network. The proxy looks up the name when there is one."""

    def __init__(self, inner: httpx.BaseTransport, proxied: bool) -> None:
        self._inner = inner
        self._proxied = proxied

    def close(self) -> None:
        self._inner.close()

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        host = request.url.host
        if self._proxied:
            if "." not in host or re.fullmatch(r"[\d.]+|.*:.*", host):
                raise httpx.ConnectError(f"{host} is not a public name")
            return self._inner.handle_request(request)
        checked = httpx.Request(
            request.method,
            request.url.copy_with(host=_public_address(host)),
            headers=request.headers,  # with the name of the host
            stream=request.stream,
            extensions={**request.extensions, "sni_hostname": host},
        )
        return self._inner.handle_request(checked)


def _resolve(policy: EgressPolicy | None) -> tuple[str | None, str]:
    # a client outside of a source obeys the general variables
    active = policy or get_active_policy() or resolve_policy("")
    if active.require_proxy and not active.proxy:
        raise httpx.ProxyError("a proxy is necessary, and there is none")
    return active.proxy, active.user_agent


@cache
def _tls() -> ssl.SSLContext:
    """It takes 10 ms to make, so all clients use the same one."""
    return httpx.create_ssl_context(trust_env=False)


@cache
def _connections(proxy: str | None) -> httpx.HTTPTransport:
    """The open connections of this process, which each client can use again."""
    return httpx.HTTPTransport(verify=_tls(), proxy=proxy, retries=0)


def client(
    policy: EgressPolicy | None = None,
    *,
    timeout: httpx.Timeout | None = None,
    follow_redirects: bool = True,
    public_only: bool = False,
) -> httpx.Client:
    """A configured httpx.Client: egress policy (proxy/UA), explicit timeouts,
    and transient-failure retries. Reads the active policy from the ContextVar
    when ``policy`` is None. ``public_only`` is for a link that a stranger wrote."""
    proxy, ua = _resolve(policy)
    inner: httpx.BaseTransport = _connections(proxy)
    if public_only:
        # two sites at one address must not share a connection
        own = httpx.HTTPTransport(verify=_tls(), proxy=proxy, retries=0)
        inner = _PublicOnly(own, proxied=bool(proxy))
    transport = _RetryTransport(inner, proxy=proxy, shared=not public_only)
    return httpx.Client(
        transport=transport,
        timeout=timeout or _default_timeout(),
        follow_redirects=follow_redirects,
        headers={"User-Agent": ua},
        trust_env=False,
    )


def async_client(
    policy: EgressPolicy | None = None,
    *,
    timeout: httpx.Timeout | None = None,
    follow_redirects: bool = True,
) -> httpx.AsyncClient:
    """Async variant of `client()`."""
    proxy, ua = _resolve(policy)
    transport = _AsyncRetryTransport(
        httpx.AsyncHTTPTransport(verify=_tls(), proxy=proxy, retries=0), proxy=proxy
    )
    return httpx.AsyncClient(
        transport=transport,
        timeout=timeout or _default_timeout(),
        follow_redirects=follow_redirects,
        headers={"User-Agent": ua},
        trust_env=False,
    )
