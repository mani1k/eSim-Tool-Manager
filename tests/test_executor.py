"""Tests for the single subprocess execution point."""

from __future__ import annotations

import subprocess
from types import SimpleNamespace

import pytest

from core import executor
from core.models import ExecutionMode, PlannedCommand


def plan(*argv_lists):
    return [
        PlannedCommand(step=index + 1, description="step %d" % (index + 1), argv=list(argv), timeout_seconds=30)
        for index, argv in enumerate(argv_lists)
    ]


def test_dry_run_never_spawns_a_process(monkeypatch):
    called = []

    def fake_run(*args, **kwargs):  # pragma: no cover - must not be reached
        called.append(args)
        raise AssertionError("subprocess.run must not be called in dry-run mode")

    monkeypatch.setattr(executor.subprocess, "run", fake_run)
    events = []
    results = executor.run_plan(
        plan(["brew", "install", "demo"]),
        ExecutionMode.DRY_RUN,
        on_event=lambda **kwargs: events.append(kwargs),
    )

    assert called == []
    assert len(results) == 1
    assert results[0].simulated is True
    assert results[0].executed is False
    assert results[0].ok is False  # a simulation is never a success
    assert any(event["level"] == "SIMULATED" for event in events)
    assert any("SIMULATED" in event["message"] for event in events)


def test_live_run_uses_argv_list_and_shell_false(monkeypatch):
    recorded = {}

    def fake_run(argv, **kwargs):
        recorded["argv"] = argv
        recorded["kwargs"] = kwargs
        return SimpleNamespace(returncode=0, stdout="installed\n", stderr="")

    monkeypatch.setattr(executor.subprocess, "run", fake_run)
    results = executor.run_plan(plan(["brew", "install", "demo"]), ExecutionMode.LIVE)

    assert isinstance(recorded["argv"], list)
    assert recorded["argv"] == ["brew", "install", "demo"]
    assert recorded["kwargs"]["shell"] is False
    assert recorded["kwargs"]["timeout"] == 30
    assert recorded["kwargs"]["stdin"] is subprocess.DEVNULL
    assert results[0].ok is True
    assert results[0].stdout.strip() == "installed"


def test_live_run_stops_at_first_failure(monkeypatch):
    calls = []

    def fake_run(argv, **kwargs):
        calls.append(argv)
        return SimpleNamespace(returncode=1, stdout="", stderr="E: Unable to locate package demo")

    monkeypatch.setattr(executor.subprocess, "run", fake_run)
    results = executor.run_plan(
        plan(["apt-get", "install", "demo"], ["apt-get", "install", "other"]),
        ExecutionMode.LIVE,
    )

    assert len(calls) == 1
    assert len(results) == 1
    assert results[0].ok is False
    assert "Unable to locate" in results[0].stderr


def test_missing_executable_is_captured_not_raised(monkeypatch):
    def fake_run(argv, **kwargs):
        raise FileNotFoundError(2, "No such file or directory", argv[0])

    monkeypatch.setattr(executor.subprocess, "run", fake_run)
    results = executor.run_plan(plan(["definitely-not-a-real-binary-xyz"]), ExecutionMode.LIVE)

    assert results[0].executed is False
    assert "command not found" in (results[0].error or "")
    assert results[0].ok is False


def test_timeout_is_reported(monkeypatch):
    def fake_run(argv, **kwargs):
        raise subprocess.TimeoutExpired(cmd=argv, timeout=kwargs.get("timeout"))

    monkeypatch.setattr(executor.subprocess, "run", fake_run)
    results = executor.run_plan(plan(["brew", "install", "demo"]), ExecutionMode.LIVE)

    assert results[0].timed_out is True
    assert results[0].ok is False
    assert "timed out" in (results[0].error or "")


def test_cancel_event_prevents_execution(monkeypatch):
    import threading

    def fake_run(*args, **kwargs):  # pragma: no cover
        raise AssertionError("cancelled plan must not run")

    monkeypatch.setattr(executor.subprocess, "run", fake_run)
    cancel = threading.Event()
    cancel.set()
    events = []
    results = executor.run_plan(
        plan(["brew", "install", "demo"]),
        ExecutionMode.LIVE,
        on_event=lambda **kwargs: events.append(kwargs),
        cancel_event=cancel,
    )

    assert results == []
    assert any(event["event"] == "cancelled" for event in events)


def test_probe_argv_reports_missing_command_without_raising():
    result = executor.probe_argv(["definitely-not-a-real-binary-xyz", "--version"], timeout=3)
    assert result.ok is False
    assert result.exit_code is None
    assert "command not found" in (result.error or "")


def test_probe_argv_captures_successful_output():
    result = executor.probe_argv(["sh", "-c", "echo 7.5"], timeout=5)
    # ``sh`` is allowed here because this is a test probe, not a configured command.
    assert result.exit_code == 0
    assert result.stdout.strip() == "7.5"


def test_is_available_detects_shell():
    assert executor.is_available("sh") is True
    assert executor.is_available("definitely-not-a-real-binary-xyz") is False


def test_build_env_is_non_interactive():
    env = executor.build_env({"EXTRA": "1"})
    assert env["LC_ALL"] == "C"
    assert env["HOMEBREW_NO_AUTO_UPDATE"] == "1"
    assert env["DEBIAN_FRONTEND"] == "noninteractive"
    assert env["EXTRA"] == "1"
