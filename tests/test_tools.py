"""The follow-up searches that a result starts, and the helpers of pastes."""

from datetime import datetime, timedelta, timezone

from eidolon.core.findings import Credential
from eidolon.core.state import InputClassification, PipelineState
from eidolon.pipeline.correlate import _valid_pivot_value, new_pivots
from eidolon.sources.paste import _is_recent, _paste_url


def test_a_recent_paste():
    now = datetime.now(timezone.utc)
    assert _is_recent((now - timedelta(days=10)).isoformat())
    assert not _is_recent((now - timedelta(days=200)).isoformat())


def test_the_link_of_a_paste():
    assert "pastebin.com/abc123" in _paste_url("Pastebin", "abc123")
    assert "pastie.org" in _paste_url("Pastie", "xyz")


class TestDeterministicPivots:
    def _make_state(self, primary_email: str, dehashed_entries: list[dict]):
        findings = [
            Credential(
                dedup_key=f"credential:{e.get('database_name', 'db')}:{e['email']}:u:nosec",
                source_breach=e.get("database_name", "db"),
                email=e["email"],
            )
            for e in dehashed_entries
        ]
        return PipelineState(
            raw_input=primary_email,
            classifications=[
                InputClassification(
                    type="email", value=primary_email, raw=primary_email
                )
            ],
            findings=findings,
        )

    def test_plus_alias_detected(self):
        state = self._make_state(
            "user@gmail.com",
            [{"email": "user+amazon@gmail.com", "database_name": "SomeSite"}],
        )
        pivots = new_pivots(state, set())
        assert len(pivots) == 1
        assert pivots[0].type == "email"
        assert pivots[0].value == "user+amazon@gmail.com"

    def test_alternate_domain_dropped(self):
        # Same local-part, different domain — NOT evidence it's the same person.
        state = self._make_state(
            "user@gmail.com",
            [{"email": "user@comcast.net", "database_name": "SomeSite"}],
        )
        assert new_pivots(state, set()) == []

    def test_gmail_dot_variant_pivots(self):
        # nichole.lopez is the same mailbox as nicholelopez, but HIBP treats the
        # string as distinct — so it's a grounded, worth-searching alternate.
        state = self._make_state(
            "nicholelopez@gmail.com",
            [{"email": "nichole.lopez@gmail.com", "database_name": "SomeSite"}],
        )
        pivots = new_pivots(state, set())
        assert len(pivots) == 1
        assert pivots[0].value == "nichole.lopez@gmail.com"

    def test_original_email_not_duplicated(self):
        state = self._make_state(
            "user@gmail.com",
            [{"email": "user@gmail.com", "database_name": "SomeSite"}],
        )
        pivots = new_pivots(state, set())
        assert pivots == []

    def test_dedup_across_entries(self):
        state = self._make_state(
            "user@gmail.com",
            [
                {"email": "user+a@gmail.com", "database_name": "Site1"},
                {"email": "user+a@gmail.com", "database_name": "Site2"},
            ],
        )
        pivots = new_pivots(state, set())
        assert len(pivots) == 1

    def test_capped_at_three(self):
        # Only same-mailbox (+alias) variants qualify, so use four of those.
        state = self._make_state(
            "user@gmail.com",
            [
                {"email": "user+1@gmail.com"},
                {"email": "user+2@gmail.com"},
                {"email": "user+3@gmail.com"},
                {"email": "user+4@gmail.com"},
            ],
        )
        pivots = new_pivots(state, set())
        assert len(pivots) == 3

    def test_no_dehashed_result_returns_empty(self):
        state = PipelineState(
            raw_input="user@gmail.com",
            classifications=[
                InputClassification(
                    type="email", value="user@gmail.com", raw="user@gmail.com"
                )
            ],
        )
        assert new_pivots(state, set()) == []


class TestPivotValueValidation:
    def test_ip_pivot_requires_real_ip(self):
        assert _valid_pivot_value("ip", "8.8.8.8")
        assert _valid_pivot_value("ip", "2001:4860:4860::8888")
        # the real-world bug: a description instead of an IP
        assert not _valid_pivot_value(
            "ip", "IP addresses found in breaches (e.g. Apollo, DataCamp)"
        )

    def test_email_and_phone_pivots_sanity_checked(self):
        assert _valid_pivot_value("email", "a@b.com")
        assert not _valid_pivot_value("email", "no address here")
        assert _valid_pivot_value("phone", "+1 214 335 4529")
        assert not _valid_pivot_value("phone", "her mobile number")

    def test_freeform_types_stay_permissive(self):
        assert _valid_pivot_value("username", "johndoe")
        assert _valid_pivot_value("name", "john doe")
