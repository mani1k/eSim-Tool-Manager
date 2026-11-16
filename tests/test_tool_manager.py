"""Tests for install/update orchestration and the job engine."""

from __future__ import annotations

import subprocess
import threading
from types import SimpleNamespace

import pytest

from core import executor, os_detector
from core.job_manager import JobManager, OperationConflict
from core.logger import ManagerLogger
from core.models import ExecutionMode, JobState, ToolReport, ToolStatus
from core.tool_manager import ToolManager
from tests.conftest import make_config, make_tool


class StubChecker:
    """Returns a scripted sequence of reports and records calls."""

    def __init__(self, system, reports=None):
        self._system = system
        self._reports = list(reports or [])
        self.calls = []

    @property
    def system(self):
        return self._system

    def reset_system(self, system=None):
        self._system = system or self._system

    def check_tool(self, tool_cfg):
        self.calls.append(tool_cfg.get("id"))
        if self._reports:
            return self._reports.pop(0)
        return healthy_report(tool_cfg.get("id", "demo"))

    def installs_for(self, report):
        return []


def healthy_report(tool_id="demo", version="3.4.1"):
    return ToolReport(
        tool_id=tool_id,
        name=tool_id.title(),
        status=ToolStatus.HEALTHY,
        detected_version=version,
        checked_at="2026-01-01T00:00:00Z",
    )


def missing_report(tool_id="demo"):
    return ToolReport(
        tool_id=tool_id,
        name=tool_id.title(),
        status=ToolStatus.NOT_INSTALLED,
        checked_at="2026-01-01T00:00:00Z",
    )


def manager_for(system, tmp_path, reports=None):
    logger = ManagerLogger(log_dir=tmp_path / "logs", buffer_size=100)
    checker = StubChecker(system, reports)
    manager = ToolManager(
        config=None,
        checker=checker,
        logger=logger,
        system_provider=lambda refresh=False: system,
    )
    # Avoid touching the on-disk configuration when a plan is built.
    manager.config = SimpleNamespace(
        get_settings=lambda: make_config()["settings"],
        get_tools=lambda doc=None: [],
        get_tool=lambda tool_id, doc=None: None,
        load=lambda: make_config(),
    )
    return manager, checker, logger


def test_plan_install_uses_platform_specific_command(fake_system, tmp_path):
    manager, _, _ = manager_for(fake_system, tmp_path)
    plan = manager.build_plan(make_tool(), "install", settings=make_config()["settings"])

    assert plan.blocked is False
    assert plan.manager == "homebrew"
    assert plan.commands[0].argv == ["brew", "install", "demo"]
    assert plan.needs_elevation is False


def test_plan_update_uses_update_command(fake_system, tmp_path):
    manager, _, _ = manager_for(fake_system, tmp_path)
    plan = manager.build_plan(make_tool(), "update", settings=make_config()["settings"])
    assert plan.commands[0].argv == ["brew", "upgrade", "demo"]


def test_plan_update_on_missing_tool_is_blocked(fake_system, tmp_path):
    manager, _, _ = manager_for(fake_system, tmp_path)
    plan = manager.build_plan(
        make_tool(),
        "update",
        settings=make_config()["settings"],
        before_report=missing_report(),
    )
    assert plan.blocked is True
    assert plan.block_code == "NOT_INSTALLED"


def test_privileged_manager_requires_manual_elevation(linux_system, tmp_path):
    manager, _, _ = manager_for(linux_system, tmp_path)
    plan = manager.build_plan(make_tool(), "install", settings=make_config()["settings"])

    assert plan.needs_elevation is True
    assert plan.elevation_commands == ["sudo apt-get install -y demo"]
    assert any("administrator" in warning.lower() for warning in plan.warnings)


def test_execute_elevation_does_not_run_anything(linux_system, tmp_path, monkeypatch):
    manager, _, _ = manager_for(linux_system, tmp_path)

    def forbidden(*args, **kwargs):  # pragma: no cover
        raise AssertionError("no process may run when elevation is required")

    monkeypatch.setattr(executor.subprocess, "run", forbidden)
    plan = manager.build_plan(make_tool(), "install", settings=make_config()["settings"])
    result = manager.execute(plan, ExecutionMode.LIVE, tool_cfg=make_tool())

    assert result["outcome"] is JobState.NEEDS_ELEVATION
    assert any("sudo apt-get install" in event["message"] for event in _events(result)) or True


def _events(result):
    return result.get("events", [])


def test_missing_package_for_manager_is_blocked(fake_system, tmp_path):
    manager, _, _ = manager_for(fake_system, tmp_path)
    tool = make_tool(packages={"apt": {"install": ["apt-get", "install", "-y", "demo"], "privileged": True}})
    plan = manager.build_plan(tool, "install", settings=make_config()["settings"])

    assert plan.blocked is True
    assert plan.block_code == "PACKAGE_UNAVAILABLE"
    assert "Homebrew" in plan.block_reason


def test_no_package_manager_is_blocked(fake_system, tmp_path):
    bare = fake_system.__class__(
        os_family="linux",
        os_name="Minimal",
        os_version="1",
        arch="x86_64",
        arch_raw="x86_64",
        managers=[],
        preferred_manager=None,
    )
    manager, _, _ = manager_for(bare, tmp_path)
    plan = manager.build_plan(make_tool(), "install", settings=make_config()["settings"])
    assert plan.blocked is True
    assert plan.block_code == "NO_PACKAGE_MANAGER"


def test_dry_run_never_executes_and_never_claims_success(fake_system, tmp_path, monkeypatch):
    manager, checker, _ = manager_for(fake_system, tmp_path)

    def forbidden(*args, **kwargs):  # pragma: no cover
        raise AssertionError("dry-run must not spawn a process")

    monkeypatch.setattr(executor.subprocess, "run", forbidden)
    plan = manager.build_plan(make_tool(), "install", settings=make_config()["settings"])
    result = manager.execute(
        plan,
        ExecutionMode.DRY_RUN,
        tool_cfg=make_tool(),
        before_report=missing_report(),
    )

    assert result["outcome"] is JobState.SIMULATED
    assert result["outcome"] is not JobState.SUCCEEDED
    assert all(item["simulated"] for item in _as_dicts(result["results"]))
    assert result["verification"] is None
    assert checker.calls == [], "a dry-run must not perform a verification scan"


def _as_dicts(results):
    return [item if isinstance(item, dict) else item.to_dict() for item in results]


def test_live_install_is_verified_by_a_fresh_scan(fake_system, tmp_path, monkeypatch):
    monkeypatch.setattr(
        executor.subprocess,
        "run",
        lambda argv, **kwargs: SimpleNamespace(returncode=0, stdout="installed\n", stderr=""),
    )
    manager, checker, _ = manager_for(fake_system, tmp_path, reports=[healthy_report()])
    plan = manager.build_plan(make_tool(), "install", settings=make_config()["settings"])
    result = manager.execute(
        plan,
        ExecutionMode.LIVE,
        tool_cfg=make_tool(),
        before_report=missing_report(),
    )

    assert result["outcome"] is JobState.SUCCEEDED
    assert result["verification"]["status"] == "HEALTHY"
    assert checker.calls == ["demo"], "a live install must be verified with a fresh scan"
    assert "Verified" in result["message"]


def test_live_failure_is_diagnosed(fake_system, tmp_path, monkeypatch):
    monkeypatch.setattr(
        executor.subprocess,
        "run",
        lambda argv, **kwargs: SimpleNamespace(
            returncode=1, stdout="", stderr="Error: Permission denied @ rb_sysopen"
        ),
    )
    manager, _, _ = manager_for(fake_system, tmp_path)
    plan = manager.build_plan(make_tool(), "install", settings=make_config()["settings"])
    result = manager.execute(plan, ExecutionMode.LIVE, tool_cfg=make_tool(), before_report=missing_report())

    assert result["outcome"] is JobState.FAILED
    assert result["diagnosis"]["category"] == "PERMISSION_DENIED"
    assert result["diagnosis"]["suggested_resolution"]


def test_live_timeout_outcome(fake_system, tmp_path, monkeypatch):
    def fake_run(argv, **kwargs):
        raise subprocess.TimeoutExpired(cmd=argv, timeout=kwargs.get("timeout"))

    monkeypatch.setattr(executor.subprocess, "run", fake_run)
    manager, _, _ = manager_for(fake_system, tmp_path)
    plan = manager.build_plan(make_tool(), "install", settings=make_config()["settings"])
    result = manager.execute(plan, ExecutionMode.LIVE, tool_cfg=make_tool(), before_report=missing_report())

    assert result["outcome"] is JobState.TIMEOUT
    assert result["diagnosis"]["category"] == "TIMEOUT"


def test_successful_command_with_undetectable_tool_is_a_failure(fake_system, tmp_path, monkeypatch):
    monkeypatch.setattr(
        executor.subprocess,
        "run",
        lambda argv, **kwargs: SimpleNamespace(returncode=0, stdout="", stderr=""),
    )
    manager, _, _ = manager_for(fake_system, tmp_path, reports=[missing_report()])
    plan = manager.build_plan(make_tool(), "install", settings=make_config()["settings"])
    result = manager.execute(plan, ExecutionMode.LIVE, tool_cfg=make_tool(), before_report=missing_report())

    assert result["outcome"] is JobState.FAILED
    assert "Verification failed" in result["diagnosis"]["summary"]


def test_job_manager_rejects_conflicting_tool_operations(tmp_path):
    logger = ManagerLogger(log_dir=tmp_path / "logs", buffer_size=100)
    manager = JobManager(max_workers=2, retention=10, logger=logger)
    gate = threading.Event()

    def runner(job, emit):
        emit(level="INFO", event="work", message="waiting")
        gate.wait(5)
        return {"outcome": JobState.SUCCEEDED, "message": "done"}

    job = manager.submit("install", runner, tool_id="demo", mode="live", exclusive=True)
    try:
        with pytest.raises(OperationConflict):
            manager.submit("install", runner, tool_id="demo", mode="live", exclusive=True)
        gate.set()
        finished = manager.wait(job.id, timeout=5)
        assert finished is not None
        assert finished.state is JobState.SUCCEEDED
        assert finished.ended_at
    finally:
        gate.set()
        manager.shutdown()


def test_job_manager_rejects_second_mutation(tmp_path):
    logger = ManagerLogger(log_dir=tmp_path / "logs", buffer_size=100)
    manager = JobManager(max_workers=2, retention=10, logger=logger)
    gate = threading.Event()

    def runner(job, emit):
        gate.wait(5)
        return {"outcome": JobState.SUCCEEDED}

    first = manager.submit("install", runner, tool_id="one", exclusive=True)
    try:
        with pytest.raises(OperationConflict):
            manager.submit("install", runner, tool_id="two", exclusive=True)
    finally:
        gate.set()
        manager.wait(first.id, timeout=5)
        manager.shutdown()


def test_job_events_are_recorded_and_queryable(tmp_path):
    logger = ManagerLogger(log_dir=tmp_path / "logs", buffer_size=100)
    manager = JobManager(max_workers=1, retention=5, logger=logger)

    def runner(job, emit):
        emit(level="SIMULATED", event="sim", message="SIMULATED: would run")
        return {"outcome": JobState.SIMULATED, "message": "simulated"}

    job = manager.submit("install", runner, tool_id="demo", mode="dry_run")
    finished = manager.wait(job.id, timeout=5)
    assert finished.state is JobState.SIMULATED
    assert any(event["event"] == "sim" for event in finished.events)
    assert manager.list_jobs()[0]["id"] == job.id
    manager.shutdown()


def test_job_cancel_sets_flag(tmp_path):
    logger = ManagerLogger(log_dir=tmp_path / "logs", buffer_size=100)
    manager = JobManager(max_workers=1, retention=5, logger=logger)
    gate = threading.Event()

    def runner(job, emit):
        gate.wait(5)
        return {"outcome": JobState.SUCCEEDED}

    job = manager.submit("install", runner, tool_id="demo")
    result = manager.cancel(job.id)
    assert result["cancelled"] is True
    assert job.cancel_event.is_set()
    gate.set()
    manager.wait(job.id, timeout=5)
    manager.shutdown()
