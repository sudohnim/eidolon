"""Profiles with the same picture belong together."""

import hashlib
import io
import random
import threading
import time

import httpx
import pytest
from PIL import Image

from eidolon.core.findings import Account, Confidence
from eidolon.core.request import ScanRequest
from eidolon.core.state import ScanState
from eidolon.pipeline import pictures
from eidolon.pipeline.collect import _apply_selector_confidence
from eidolon.pipeline.intake import intake
from eidolon.pipeline.matching import match_node
from eidolon.pipeline.steps import judge_node
from eidolon.report.builders import _clues


def picture(seed, size=320, kind="PNG"):
    rng = random.Random(seed)
    small = Image.frombytes("L", (9, 8), bytes(rng.randrange(256) for _ in range(72)))
    out = io.BytesIO()
    small.resize((size, size), Image.Resampling.BICUBIC).convert("RGB").save(out, kind)
    return out.getvalue()


FILES = {
    "/me.png": picture(1),
    "/me-small.jpg": picture(1, 96, "JPEG"),
    "/other.png": picture(2),
    "/flat.png": picture(3).replace(b"IDAT", b"XXXX"),
}


def account(platform, url, confidence=Confidence.UNVERIFIED):
    return Account(
        dedup_key=f"account:{platform}",
        platform=platform,
        confidence=confidence,
        payload={"profile": {"image": url}},
    )


@pytest.fixture
def link(monkeypatch):
    monkeypatch.setenv("TEST_MODE", "false")
    asked = []

    def answer(request):
        asked.append(str(request.url))
        data = FILES.get(request.url.path)
        return httpx.Response(200 if data else 404, content=data or b"")

    transport = httpx.MockTransport(answer)
    monkeypatch.setattr(
        pictures, "client", lambda **_: httpx.Client(transport=transport)
    )

    def run(*accounts):
        state = match_node(pictures.picture_node(ScanState(findings=accounts)))
        return state.findings, asked

    return run


def test_a_copy_of_a_proven_picture_makes_a_profile_probable(link):
    (a, b, c, d), _ = link(
        account("GitHub", "https://a.com/me.png", Confidence.CONFIRMED),
        account("Trello", "https://b.com/me-small.jpg"),
        account("X", "https://c.com/other.png"),
        account("Y", "https://d.com/flat.png"),
    )
    assert [x.confidence.value for x in (a, b, c, d)] == [
        "confirmed",
        "probable",
        "unverified",
        "unverified",
    ]
    assert "same picture as GitHub" in _clues(b)


def test_a_shared_picture_alone_proves_no_identity(link):
    found, _ = link(
        account("A", "https://a.com/me.png"), account("B", "https://b.com/me.png")
    )
    assert {f.confidence.value for f in found} == {"unverified"}
    assert found[0].payload["same_as"] == {"picture": ["B"]}


def test_a_picture_of_a_rejected_person_marks_the_profile(link):
    link(account("A", "https://a.com/me.png"))
    other, twin, own = (
        account("A", "https://a.com/me.png"),
        account("B", "https://b.com/me-small.jpg", Confidence.PROBABLE),
        account("C", "https://c.com/me.png", Confidence.CONFIRMED),
    )
    other.url = "https://a.com/other"
    state = ScanState(findings=[twin, own, other], not_mine=[other.url])
    twin, own = judge_node(pictures.picture_node(state)).findings
    assert (twin.confidence, own.confidence) == ("unverified", "confirmed")
    assert "rejected" in twin.payload["other_person"]


def test_only_public_https_pictures_are_read(link):
    _, asked = link(
        account("A", "http://a.com/me.png"),
        account("B", "https://127.0.0.1/me.png"),
        account("C", "https://localhost/me.png"),
        account("D", "https://d.com/default/me.png"),
        account("E", "https://e.com/me.png"),
        account("F", "https://www.gravatar.com/avatar/1?d=mm"),
    )
    assert sorted(asked) == [
        "https://e.com/me.png",
        "https://www.gravatar.com/avatar/1?d=404&s=200",
    ]


def test_a_slow_picture_does_not_hold_the_scan(link, monkeypatch):
    slow = threading.Event()
    real = pictures._fetch
    monkeypatch.setattr(pictures, "MAX_SECONDS", 0.2)
    monkeypatch.setattr(
        pictures, "_fetch", lambda url: slow.wait(10) if "slow" in url else real(url)
    )
    started = time.monotonic()
    found, _ = link(
        account("A", "https://slow.com/me.png"), account("B", "https://b.com/me.png")
    )
    slow.set()
    assert time.monotonic() - started < 2
    assert ["picture" in f.payload for f in found] == [False, True]


def test_the_gravatar_hash_of_the_email_proves_the_account():
    state = intake(ScanRequest(email="jane@b.com"))
    hit = account("WordPress", "")
    hit.selector = "jane"
    hit.payload["profile"]["md5"] = hashlib.md5(b"jane@b.com").hexdigest()
    [found], _ = _apply_selector_confidence(state, [hit])
    assert found.confidence == Confidence.CONFIRMED
