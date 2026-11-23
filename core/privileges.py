"""Read-only detection of an already elevated process.

The manager never obtains privileges: it does not run sudo, pkexec, UAC prompts
or any other elevation mechanism.  The only question this module answers is
whether the process it is already running in has administrator rights, so an
approved privileged package command can be executed as-is instead of being
returned to the user as a ``NEEDS_ELEVATION`` recommendation.

Both probes are best-effort and fail closed: any error means "not elevated".
"""

from __future__ import annotations

import os
import sys


def unix_is_root() -> bool:
    """True when the current POSIX process has effective uid 0."""

    geteuid = getattr(os, "geteuid", None)
    if geteuid is None:
        return False
    try:
        return geteuid() == 0
    except Exception:  # pragma: no cover - defensive, fail closed
        return False


def windows_is_admin() -> bool:
    """True when the current Windows process runs with an elevated token.

    Uses the documented ``IsUserAnAdmin`` shell helper through ``ctypes``.
    Import and call are guarded so a non-Windows host or a restricted Python
    build simply reports "not elevated".
    """

    try:  # pragma: no cover - only exercised on Windows
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except Exception:  # pragma: no cover - defensive
        return False


def is_elevated(platform: str = "") -> bool:
    """Return whether this process is already elevated on ``platform``.

    ``platform`` defaults to ``sys.platform`` and exists so tests can exercise
    both branches without changing global interpreter state.
    """

    system = platform or sys.platform
    if system.startswith("win"):
        return windows_is_admin()
    return unix_is_root()
