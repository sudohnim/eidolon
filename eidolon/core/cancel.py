"""Stop a scan that runs in the background.

A scan has a flag, and each thread of the scan sees it. No new search starts when it
is set, and a program that runs is stopped. A request that waits for its answer ends
by itself.
"""

from __future__ import annotations

import subprocess
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor
from contextvars import ContextVar, copy_context
from typing import Any

#: the flag of the scan that this thread belongs to
FLAG: ContextVar[threading.Event | None] = ContextVar("FLAG", default=None)


class Cancelled(Exception):
    """The user stopped the scan."""


def check() -> None:
    flag = FLAG.get()
    if flag and flag.is_set():
        raise Cancelled("the scan was cancelled")


class Pool(ThreadPoolExecutor):
    """Its threads belong to the same scan as the caller."""

    def submit(self, fn: Any, /, *args: Any, **kwargs: Any) -> Future:
        return super().submit(copy_context().run, fn, *args, **kwargs)


def run_program(
    command: list[str], timeout: float, input: str | None = None, **options: Any
) -> subprocess.CompletedProcess[str]:
    """``subprocess.run`` with the output as text, for a program that runs long."""
    if FLAG.get() is None:
        return subprocess.run(
            command,
            input=input,
            timeout=timeout,
            capture_output=True,
            text=True,
            **options,
        )
    if input is not None:
        options["stdin"] = subprocess.PIPE
    end = time.monotonic() + timeout
    with subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        **options,
    ) as program:
        while True:
            try:
                out, err = program.communicate(input, timeout=0.5)
                code = program.returncode
                return subprocess.CompletedProcess(command, code, out, err)
            except subprocess.TimeoutExpired:
                input = None
                try:
                    check()
                    if time.monotonic() > end:
                        raise
                except BaseException:
                    program.kill()
                    raise
