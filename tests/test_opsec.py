"""The egress policy: proxy, pauses and User-Agent."""

import os
import re
import threading
import time
from pathlib import Path

import httpx
import pytest

from eidolon.core.egress import (
    EgressPolicy,
    _parse_pacing,
    bind_policy,
    enforce_pacing_for_run,
    get_active_policy,
    resolve_policy,
    unbind_policy,
)
from eidolon.sources.inputs import EmailInput


class TestParsePacing:
    def test_empty_string_returns_zeros(self):
        assert _parse_pacing("") == (0.0, 0.0)
        assert _parse_pacing("  ") == (0.0, 0.0)

    def test_single_value(self):
        assert _parse_pacing("1.5") == (1.5, 0.0)
        assert _parse_pacing("0.2") == (0.2, 0.0)

    def test_two_values(self):
        assert _parse_pacing("1.5,0.3") == (1.5, 0.3)
        assert _parse_pacing("0.1,0.05") == (0.1, 0.05)

    def test_whitespace_handling(self):
        assert _parse_pacing(" 1.5 , 0.3 ") == (1.5, 0.3)

    def test_invalid_first_value_defaults_to_zero(self):
        assert _parse_pacing("invalid") == (0.0, 0.0)
        assert _parse_pacing("invalid,0.3") == (0.0, 0.3)

    def test_invalid_second_value_defaults_to_zero(self):
        assert _parse_pacing("1.5,invalid") == (1.5, 0.0)


class TestResolvePolicy:
    def test_defaults_when_no_env(self, monkeypatch):
        # Clear all relevant env vars
        for k in list(os.environ.keys()):
            if k.startswith("EIDOLON_"):
                monkeypatch.delenv(k, raising=False)

        policy = resolve_policy("hibp")
        assert policy.proxy is None
        assert policy.min_interval_s == 0.0
        assert policy.jitter_s == 0.0
        assert policy.user_agent.startswith("eidolon/")
        assert policy.require_proxy is False

    def test_global_proxy(self, monkeypatch):
        monkeypatch.setenv("EIDOLON_PROXY", "http://proxy:8080")
        policy = resolve_policy("hibp")
        assert policy.proxy == "http://proxy:8080"

    def test_per_tool_proxy_overrides_global(self, monkeypatch):
        monkeypatch.setenv("EIDOLON_PROXY", "http://global:8080")
        monkeypatch.setenv("EIDOLON_PROXY_HIBP", "http://tool:8080")
        policy = resolve_policy("hibp")
        assert policy.proxy == "http://tool:8080"

    def test_global_pacing(self, monkeypatch):
        monkeypatch.setenv("EIDOLON_PACING", "0.5,0.1")
        policy = resolve_policy("shodan")
        assert policy.min_interval_s == 0.5
        assert policy.jitter_s == 0.1

    def test_per_tool_pacing_overrides_global(self, monkeypatch):
        monkeypatch.setenv("EIDOLON_PACING", "0.5,0.1")
        monkeypatch.setenv("EIDOLON_PACING_SHODAN", "1.0,0.2")
        policy = resolve_policy("shodan")
        assert policy.min_interval_s == 1.0
        assert policy.jitter_s == 0.2

    def test_custom_user_agent(self, monkeypatch):
        monkeypatch.setenv("EIDOLON_USER_AGENT", "custom-agent/1.0")
        policy = resolve_policy("hibp")
        assert policy.user_agent == "custom-agent/1.0"

    def test_require_proxy_true_values(self, monkeypatch):
        for val in ("1", "true", "yes", "on", "True", "YES"):
            monkeypatch.setenv("EIDOLON_REQUIRE_PROXY", val)
            policy = resolve_policy("hibp")
            assert policy.require_proxy is True

    def test_require_proxy_false_values(self, monkeypatch):
        for val in ("0", "false", "no", "off", "", "maybe"):
            monkeypatch.setenv("EIDOLON_REQUIRE_PROXY", val)
            policy = resolve_policy("hibp")
            assert policy.require_proxy is False

    def test_tool_name_normalization(self, monkeypatch):
        monkeypatch.setenv("EIDOLON_PROXY_FAST_PEOPLE_SEARCH", "http://fps:8080")
        policy = resolve_policy("fast-people-search")
        assert policy.proxy == "http://fps:8080"


class TestContextVarBinding:
    def test_get_active_policy_returns_none_by_default(self):
        assert get_active_policy() is None

    def test_bind_and_unbind(self):
        policy = EgressPolicy(proxy="http://test:8080")
        token = bind_policy(policy)
        try:
            assert get_active_policy() == policy
        finally:
            unbind_policy(token)
        assert get_active_policy() is None

    def test_nested_binding_restores_previous(self):
        policy1 = EgressPolicy(proxy="http://proxy1:8080")
        policy2 = EgressPolicy(proxy="http://proxy2:8080")

        token1 = bind_policy(policy1)
        assert get_active_policy() == policy1

        token2 = bind_policy(policy2)
        assert get_active_policy() == policy2

        unbind_policy(token2)
        assert get_active_policy() == policy1

        unbind_policy(token1)
        assert get_active_policy() is None


class TestPacingEnforcement:
    def test_no_pacing_no_delay(self, monkeypatch):
        monkeypatch.delenv("EIDOLON_PACING", raising=False)
        monkeypatch.delenv("EIDOLON_PACING_HIBP", raising=False)

        policy = EgressPolicy()
        token = bind_policy(policy)
        try:
            start = time.monotonic()
            enforce_pacing_for_run("hibp")
            enforce_pacing_for_run("hibp")
            elapsed = time.monotonic() - start
            assert elapsed < 0.1  # Should be nearly instant
        finally:
            unbind_policy(token)

    def test_pacing_enforces_minimum_interval(self, monkeypatch):
        monkeypatch.setenv("EIDOLON_PACING_HIBP", "0.15,0.0")

        policy = resolve_policy("hibp")
        token = bind_policy(policy)
        try:
            start = time.monotonic()
            enforce_pacing_for_run("hibp")
            enforce_pacing_for_run("hibp")
            elapsed = time.monotonic() - start
            # Two calls with 0.15 min_interval should take at least 0.15s
            assert elapsed >= 0.13  # Allow small margin
        finally:
            unbind_policy(token)

    def test_a_pause_for_one_vendor_does_not_stop_another_one(self):
        def slow():
            token = bind_policy(EgressPolicy(min_interval_s=0.5))
            for _ in range(2):
                enforce_pacing_for_run("vendor-a")
            unbind_policy(token)

        thread = threading.Thread(target=slow)
        thread.start()
        time.sleep(0.1)
        token = bind_policy(EgressPolicy(min_interval_s=0.5))
        start = time.monotonic()
        enforce_pacing_for_run("vendor-b")
        elapsed = time.monotonic() - start
        unbind_policy(token)
        thread.join()
        assert elapsed < 0.2

    def test_pacing_is_per_tool(self, monkeypatch):
        monkeypatch.setenv("EIDOLON_PACING_HIBP", "0.15,0.0")
        monkeypatch.delenv("EIDOLON_PACING_SHODAN", raising=False)

        policy_hibp = resolve_policy("hibp")
        policy_shodan = resolve_policy("shodan")

        # Test hibp with pacing
        token = bind_policy(policy_hibp)
        try:
            start = time.monotonic()
            enforce_pacing_for_run("hibp")
            enforce_pacing_for_run("hibp")
            hibp_elapsed = time.monotonic() - start
            assert hibp_elapsed >= 0.13
        finally:
            unbind_policy(token)

        # Test shodan without pacing (reset pacing map)
        from eidolon.core import egress

        egress._last_call_ts.clear()

        token = bind_policy(policy_shodan)
        try:
            start = time.monotonic()
            enforce_pacing_for_run("shodan")
            enforce_pacing_for_run("shodan")
            shodan_elapsed = time.monotonic() - start
            assert shodan_elapsed < 0.1
        finally:
            unbind_policy(token)

    def test_pacing_shared_across_threads_process_global(self, monkeypatch):
        """Pacing map is process-global, keyed by tool name."""
        monkeypatch.setenv("EIDOLON_PACING_HIBP", "0.1,0.0")

        import threading

        results = []

        def worker():
            policy = resolve_policy("hibp")
            token = bind_policy(policy)
            try:
                start = time.monotonic()
                enforce_pacing_for_run("hibp")
                enforce_pacing_for_run("hibp")
                results.append(time.monotonic() - start)
            finally:
                unbind_policy(token)

        t1 = threading.Thread(target=worker)
        t2 = threading.Thread(target=worker)
        t1.start()
        t2.start()
        t1.join()
        t2.join()

        # Both threads share the same pacing map, so at least one should wait
        # Actually both will wait because the last_call_ts is shared
        assert any(r >= 0.08 for r in results)


class TestPolicyEquality:
    def test_same_inputs_produce_equal_policy(self, monkeypatch):
        monkeypatch.setenv("EIDOLON_PROXY", "http://proxy:8080")
        monkeypatch.setenv("EIDOLON_PACING", "1.0,0.5")

        p1 = resolve_policy("hibp")
        p2 = resolve_policy("hibp")
        assert p1 == p2

    def test_different_tool_names_produce_different_policies_when_per_tool_env(
        self, monkeypatch
    ):
        monkeypatch.setenv("EIDOLON_PROXY_HIBP", "http://hibp:8080")
        monkeypatch.setenv("EIDOLON_PROXY_SHODAN", "http://shodan:8080")

        p1 = resolve_policy("hibp")
        p2 = resolve_policy("shodan")
        assert p1.proxy != p2.proxy


class TestHttpClientHonorsPolicy:
    """Every HTTP tool builds its client through the shared helper,
    which reads the ContextVar policy (proxy + UA + trust_env=False)."""

    def _setenv(self, monkeypatch):
        for k in list(os.environ.keys()):
            if k.startswith("EIDOLON_"):
                monkeypatch.delenv(k, raising=False)

    def test_client_uses_contextvar_proxy(self, monkeypatch):
        from eidolon.core.egress import bind_policy, unbind_policy
        from eidolon.sources._http import client

        self._setenv(monkeypatch)
        token = bind_policy(
            EgressPolicy(proxy="http://socks5-host:1080", user_agent="ua/1")
        )
        try:
            with client() as c:
                # proxy now lives on the retry transport, not a Client kwarg
                assert c._transport.proxy == "http://socks5-host:1080"
                assert c.headers.get("user-agent") == "ua/1"
                assert c.trust_env is False  # ambient env can't redirect
        finally:
            unbind_policy(token)

    def test_client_direct_when_no_active_policy(self, monkeypatch):
        from eidolon.sources._http import client

        self._setenv(monkeypatch)
        with client() as c:
            assert c._transport.proxy is None
            assert c.trust_env is False

    def test_a_client_outside_of_a_source_obeys_the_proxy(self, monkeypatch):
        from eidolon.sources._http import client

        self._setenv(monkeypatch)
        monkeypatch.setenv("EIDOLON_REQUIRE_PROXY", "true")
        with pytest.raises(httpx.ProxyError):
            client()
        monkeypatch.setenv("EIDOLON_PROXY", "http://proxy:8080")
        with client() as c:
            assert c._transport.proxy == "http://proxy:8080"

    def test_explicit_policy_overrides_context(self, monkeypatch):
        from eidolon.core.egress import bind_policy, unbind_policy
        from eidolon.sources._http import client

        self._setenv(monkeypatch)
        token = bind_policy(EgressPolicy(proxy="http://ctx:8080"))
        try:
            with client(policy=EgressPolicy(proxy="http://explicit:8080")) as c:
                assert c._transport.proxy == "http://explicit:8080"
        finally:
            unbind_policy(token)

    def test_http_tools_import_the_shared_client_not_bare_httpx(self):
        """Locks the boundary: HTTP tools route through `_http.client`, and the
        async ones through `_http.async_client` - never a bare httpx client."""
        from pathlib import Path

        from eidolon import sources as sources_pkg

        banned = ("httpx.Client(", "httpx.AsyncClient(")
        http_tools = [
            "hibp.py",
            "dehashed.py",
            "whoxy.py",
            "shodan.py",
            "numverify.py",
            "courtlistener.py",
            "opencorporates.py",
            "gravatar.py",
            "github.py",
            "fec.py",
            "state_registers.py",
            "phone_registers.py",
            "name_search.py",
            "websites.py",
            "username_apis.py",
            "sec.py",
            "email_apis.py",
            "pgp.py",
            "stealer.py",
            "paste.py",
            "commoncrawl.py",
            "fastpeoplesearch.py",
            "truepeoplesearch.py",
            "holehe.py",
        ]
        for name in http_tools:
            src = (Path(sources_pkg.__file__).resolve().parent / name).read_text()
            assert (
                "from eidolon.sources._http import" in src
            ), f"{name} does not use the shared _http client"
            for banned_frag in banned:
                assert (
                    banned_frag not in src
                ), f"{name} constructs a bare httpx client ({banned_frag})"

    def test_default_timeout_is_bounded(self, monkeypatch):
        """The shared client default can't hang past a read cap."""
        from eidolon.sources._http import client

        self._setenv(monkeypatch)
        with client() as c:
            timeout = c.timeout
            assert timeout.connect < 10
            assert timeout.read <= 60
            assert timeout.pool < 20


class TestCollectBoundaryPacing:
    """Pacing is enforced at the collect boundary, so back-to-back
    runs of one tool respect min_interval_s, and zero pacing adds no latency."""

    def _clear(self):
        from eidolon.core import egress

        egress._last_call_ts.clear()

    def test_pacing_enforced_at_collect_boundary(self, monkeypatch):
        monkeypatch.setenv("EIDOLON_PACING_HIBP", "0.2,0.0")
        monkeypatch.delenv("HIBP_API_KEY", raising=False)

        from eidolon.sources.base import collect
        from eidolon.sources.hibp import Hibp

        self._clear()
        t0 = time.monotonic()
        collect(Hibp(), EmailInput(email="a@b.com"))
        collect(Hibp(), EmailInput(email="a@b.com"))
        elapsed = time.monotonic() - t0
        self._clear()
        # the second collect paces itself: at least the 0.2s minimum interval
        assert elapsed >= 0.16, f"pacing not enforced at boundary: {elapsed:.3f}s"

    def test_zero_pacing_adds_no_latency(self, monkeypatch):
        for k in list(os.environ.keys()):
            if k.startswith("EIDOLON_PACING"):
                monkeypatch.delenv(k, raising=False)
        monkeypatch.delenv("HIBP_API_KEY", raising=False)

        from eidolon.sources.base import collect
        from eidolon.sources.hibp import Hibp

        self._clear()
        t0 = time.monotonic()
        collect(Hibp(), EmailInput(email="a@b.com"))
        collect(Hibp(), EmailInput(email="a@b.com"))
        elapsed = time.monotonic() - t0
        self._clear()
        assert elapsed < 0.5, f"zero pacing still added latency: {elapsed:.3f}s"


class TestSubprocessEgress:
    """Subprocess tools inherit the policy proxy/env and a
    require_proxy-without-proxy policy skips them without spawning."""

    def test_subprocess_env_injects_proxy(self, monkeypatch):
        from eidolon.core.egress import bind_policy, subprocess_env, unbind_policy

        monkeypatch.delenv("HTTPS_PROXY", raising=False)
        token = bind_policy(EgressPolicy(proxy="http://proxy:8080"))
        try:
            env = subprocess_env(PATH="/bin")
            assert env["HTTPS_PROXY"] == "http://proxy:8080"
            assert env["HTTP_PROXY"] == "http://proxy:8080"
            assert env["ALL_PROXY"] == "http://proxy:8080"
            assert env["PATH"] == "/bin"
        finally:
            unbind_policy(token)

    def test_subprocess_env_without_policy_is_clean(self, monkeypatch):
        from eidolon.core.egress import subprocess_env

        monkeypatch.delenv("EIDOLON_PROXY", raising=False)
        monkeypatch.delenv("HTTPS_PROXY", raising=False)
        assert "HTTPS_PROXY" not in subprocess_env()

    def test_a_child_process_gets_no_key(self, monkeypatch):
        from eidolon.core.egress import subprocess_env

        monkeypatch.setenv("HIBP_API_KEY", "s3cret")
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "s3cret")
        env = subprocess_env()
        assert env["PATH"] == os.environ["PATH"] and "s3cret" not in env.values()

    def test_each_child_process_gets_these_variables_only(self):
        for path in Path("eidolon/sources").glob("*.py"):
            text = path.read_text()
            assert len(
                re.findall(r"subprocess\.run\(|run_program\(", text)
            ) == text.count("subprocess_env("), path

    def test_require_proxy_without_proxy_skips(self, monkeypatch):
        """Boundary returns 'skipped' - never egresses in the clear, and never
        masquerades as a successful empty run."""
        monkeypatch.setenv("EIDOLON_REQUIRE_PROXY", "true")
        monkeypatch.delenv("EIDOLON_PROXY", raising=False)

        from eidolon.sources.base import collect
        from eidolon.sources.ghunt import Ghunt

        monkeypatch.setattr("subprocess.run", _boom)  # must not be called
        sr = collect(Ghunt(), EmailInput(email="a@b.com"))
        assert sr.status == "skipped"
        assert "requires a proxy" in (sr.detail or "").lower()
        assert sr.findings == []

    def test_require_proxy_with_proxy_allows(self, monkeypatch):
        monkeypatch.setenv("EIDOLON_REQUIRE_PROXY", "true")
        monkeypatch.setenv("EIDOLON_PROXY", "http://proxy:8080")

        from eidolon.sources.base import collect
        from eidolon.sources.hibp import Hibp

        sr = collect(Hibp(), EmailInput(email="a@b.com"))
        assert sr.status == "ok"


def _boom(*args, **kwargs):  # pragma: no cover - sentinel that must never fire
    raise AssertionError("subprocess ran despite require_proxy without a proxy")


class TestContactedHosts:
    def test_the_evidence_names_each_host_that_got_a_request(self, monkeypatch):
        import httpx
        from pydantic import BaseModel

        from eidolon.sources import _http
        from eidolon.sources.base import Tool, collect

        monkeypatch.setenv("TEST_MODE", "false")
        monkeypatch.setattr(
            _http,
            "_connections",
            lambda _: httpx.MockTransport(lambda _: httpx.Response(200)),
        )

        class Empty(BaseModel):
            pass

        class Vendor(Tool[Empty, Empty]):
            name = "vendor"
            input_schema = output_schema = Empty

            def _run(self, inp, log):
                with _http.client() as http:
                    http.get("https://b.example/?q=secret")
                return Empty()

        class Both(Vendor):
            name = "both"

            def _run(self, inp, log):
                with _http.client() as http:
                    http.get("https://a.example/")
                # a vendor runs in its own thread
                self._run_vendors([(Vendor(), inp)])
                return Empty()

        evidence = collect(Both(), Empty()).evidence
        assert evidence and evidence.source_host == "a.example, b.example"


@pytest.mark.parametrize("wait, calls", [("3757", 1), ("0", 4)])
def test_an_hourly_limit_is_not_tried_again(wait, calls):
    import httpx

    from eidolon.sources._http import _RetryTransport

    seen = []

    def busy(request):
        seen.append(request)
        return httpx.Response(429, headers={"Retry-After": wait})

    transport = _RetryTransport(httpx.MockTransport(busy))
    with httpx.Client(transport=transport) as http:
        assert http.get("https://a.example/").status_code == 429
    assert len(seen) == calls
