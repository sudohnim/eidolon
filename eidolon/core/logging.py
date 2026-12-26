"""One log format for structlog and the standard ``logging`` module."""

from __future__ import annotations

import logging
import re
import sys

import structlog

# Processors shared by structlog-native and stdlib-routed records.
_SHARED_PROCESSORS: list = [
    structlog.stdlib.add_log_level,
    structlog.stdlib.PositionalArgumentsFormatter(),  # interpolate %s-style calls
    structlog.processors.TimeStamper(fmt="%Y-%m-%d %H:%M:%S"),
]


#: the identifiers of the people that this process scans
_private: set[str] = set()


def keep_private(*values: str) -> None:
    """Never write these identifiers to a log, also not in another notation."""
    for value in values:
        if value.startswith("+"):  # a phone number, with or without its country
            parts = list(value[-10:])
        else:
            parts = [re.escape(x) for x in re.findall(r"\w+", value)]
        if parts:
            _private.add(r"(?:\W|%[0-9a-f]{2}){0,3}".join(parts))


def redact(text: str) -> str:
    if not _private:
        return text
    longest_first = sorted(_private, key=len, reverse=True)
    return re.sub(
        rf"(?<![^\W_])(?:\+?1)?(?:{'|'.join(longest_first)})(?![^\W_])",
        "***",
        text,
        flags=re.I,
    )


class _Formatter(structlog.stdlib.ProcessorFormatter):
    def format(self, record: logging.LogRecord) -> str:
        return redact(super().format(record))


def configure_logging(level: int = logging.INFO) -> None:
    structlog.configure(
        processors=_SHARED_PROCESSORS
        + [structlog.stdlib.ProcessorFormatter.wrap_for_formatter],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=True,
    )

    formatter = _Formatter(
        foreign_pre_chain=_SHARED_PROCESSORS,
        processors=[
            structlog.stdlib.ProcessorFormatter.remove_processors_meta,
            structlog.dev.ConsoleRenderer(colors=sys.stderr.isatty()),
        ],
    )
    handler = logging.StreamHandler()
    handler.setFormatter(formatter)

    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(level)
    # httpx logs full URLs, which can hold keys, targets and results
    logging.getLogger("httpx").setLevel(logging.WARNING)


def get_logger(name: str | None = None) -> structlog.stdlib.BoundLogger:
    return structlog.get_logger(name)
