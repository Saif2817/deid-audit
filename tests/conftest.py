"""Shared pytest fixtures including the mandatory in-process zero-egress guard."""

from __future__ import annotations

import os
import socket
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import pytest

# Saved before any per-test monkeypatching so Windows harness setup (e.g. mklink /J)
# can run explicitly outside the runtime guard while every deid_audit call stays guarded.
REAL_SUBPROCESS_POPEN = subprocess.Popen


@contextmanager
def egress_guard_context() -> Iterator[list[str]]:
    """Patch Python socket, DNS, and subprocess APIs and assert zero attempts on exit."""
    attempt_ledger: list[str] = []
    mp = pytest.MonkeyPatch()

    def _make_blocker(name: str) -> Any:
        def _blocked(*_args: Any, **_kwargs: Any) -> Any:
            attempt_ledger.append(name)
            raise RuntimeError(f"Egress/subprocess blocked by zero-egress guard: {name}")

        return _blocked

    for attr in (
        "socket",
        "create_connection",
        "create_server",
        "getaddrinfo",
        "gethostbyname",
        "gethostbyname_ex",
        "gethostbyaddr",
        "getfqdn",
        "getnameinfo",
    ):
        if hasattr(socket, attr):
            mp.setattr(socket, attr, _make_blocker(f"socket.{attr}"))

    mp.setattr(subprocess, "Popen", _make_blocker("subprocess.Popen"))
    mp.setattr(os, "system", _make_blocker("os.system"))
    mp.setattr(os, "popen", _make_blocker("os.popen"))

    try:
        yield attempt_ledger
    finally:
        mp.undo()
        assert attempt_ledger == [], f"Unexpected egress/subprocess attempts: {attempt_ledger}"


@pytest.fixture(autouse=True)
def zero_egress_guard() -> Iterator[list[str]]:
    """Enforce zero in-process network, DNS, and subprocess attempts for every test."""
    with egress_guard_context() as ledger:
        yield ledger


@pytest.fixture
def harness_run_cmd() -> Any:
    """Explicit setup-only runner for OS test fixture creation (e.g., mklink /J)."""

    def _run(args: list[str]) -> subprocess.CompletedProcess[str]:
        proc = REAL_SUBPROCESS_POPEN(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        stdout, stderr = proc.communicate(timeout=15)
        return subprocess.CompletedProcess(args, proc.returncode, stdout, stderr)

    return _run
