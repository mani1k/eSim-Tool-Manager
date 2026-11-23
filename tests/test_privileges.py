"""Tests for read-only privilege detection.

Nothing here changes process privileges.  Both platform branches are exercised
by injecting the probe functions, so the suite behaves the same on macOS, Linux
and Windows runners and never depends on the user the tests happen to run as.
"""

from __future__ import annotations

import subprocess

from core import privileges


def test_unix_root_is_detected(monkeypatch):
    monkeypatch.setattr(privileges.os, "geteuid", lambda: 0, raising=False)
    assert privileges.unix_is_root() is True


def test_unix_non_root_is_not_elevated(monkeypatch):
    monkeypatch.setattr(privileges.os, "geteuid", lambda: 1000, raising=False)
    assert privileges.unix_is_root() is False


def test_missing_geteuid_fails_closed(monkeypatch):
    monkeypatch.delattr(privileges.os, "geteuid", raising=False)
    assert privileges.unix_is_root() is False


def test_windows_admin_probe_is_used(monkeypatch):
    monkeypatch.setattr(privileges, "windows_is_admin", lambda: True)
    assert privileges.is_elevated("win32") is True
    monkeypatch.setattr(privileges, "windows_is_admin", lambda: False)
    assert privileges.is_elevated("win32") is False


def test_unix_probe_is_used_for_non_windows_platforms(monkeypatch):
    monkeypatch.setattr(privileges, "unix_is_root", lambda: True)
    assert privileges.is_elevated("linux") is True
    assert privileges.is_elevated("darwin") is True


def test_elevated_detection_never_spawns_a_process(monkeypatch):
    """Elevation is detected in-process only; no helper is ever executed."""

    def forbidden(*args, **kwargs):  # pragma: no cover - only on failure
        raise AssertionError("elevation detection must not spawn a process")

    for name in ("run", "call", "check_call", "check_output", "Popen"):
        monkeypatch.setattr(subprocess, name, forbidden, raising=False)
    monkeypatch.setattr(privileges.os, "geteuid", lambda: 0, raising=False)
    # Pin the Windows probe too: a Windows runner may itself be elevated.
    monkeypatch.setattr(privileges, "windows_is_admin", lambda: False)

    assert privileges.is_elevated("linux") is True
    assert privileges.is_elevated("darwin") is True
    assert privileges.is_elevated("win32") is False


def test_privilege_module_does_not_import_process_helpers():
    source = privileges.__file__
    with open(source, encoding="utf-8") as handle:
        text = handle.read()
    assert "import subprocess" not in text
    assert "os.system" not in text
    assert "os.exec" not in text


def test_windows_probe_never_raises_without_ctypes_support(monkeypatch):
    # Simulate a non-Windows interpreter: importing ctypes.windll fails and the
    # probe must report "not elevated" instead of raising.
    import builtins

    real_import = builtins.__import__

    def guarded(name, *args, **kwargs):
        if name == "ctypes":
            raise ImportError("no ctypes on this build")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", guarded)
    assert privileges.windows_is_admin() is False
