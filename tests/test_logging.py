"""The log holds no identifier of the person."""

import logging
import sys

import pytest
import structlog

from eidolon import main as cli
from eidolon.core.logging import configure_logging, get_logger, keep_private


@pytest.fixture
def log(capsys):
    """What reaches the screen. The test calls configure_logging() itself,
    because pytest adds its own handler after the fixtures."""
    before = structlog.get_config()
    yield lambda: capsys.readouterr().err
    structlog.configure(**before)


@pytest.mark.parametrize(
    "value, text",
    [
        ("jane.roe@b.org", "GET https://x.test/?q=jane.roe%40b.org failed"),
        ("+14155550188", "no answer for (415) 555-0188 or 14155550188"),
        ("Jane Roe", "no page /name/jane-roe or JANE ROE"),
        ("janer77", "https://github.com/janer77/x"),
    ],
)
def test_no_notation_of_an_identifier_is_in_the_log(log, value, text):
    configure_logging()
    keep_private(value)
    get_logger("a").info("ok", text=text)
    logging.getLogger("b").error("%s", RuntimeError(text))
    line = log()
    for part in ("jane", "555", "roe", "0188"):
        assert part not in line.lower()


def test_a_word_that_only_contains_the_identifier_stays(log):
    configure_logging()
    keep_private("jo")
    logging.getLogger("b").error("join the job")
    assert "join the job" in log()


def test_a_scan_writes_no_identifier_to_the_log(log, monkeypatch):
    given = ["test@example.com", "+14155550100", "John Smith", "jsmith77"]
    flags = ["--email", "--phone", "--name", "--username"]
    pairs = [x for pair in zip(flags, given) for x in pair]
    monkeypatch.setattr(sys, "argv", ["eidolon", "scan", *pairs, "--state", "CA"])
    monkeypatch.setattr("builtins.input", lambda q: "1" if "Number" in q else "y")
    configure_logging()
    cli.main()
    text = log().lower()
    assert "intake: 4 identifiers" in text
    for value in ("test@example.com", "4155550100", "smith"):
        assert value not in text
