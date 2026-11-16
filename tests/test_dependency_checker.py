"""Tests for the dependency checker.

Every tool uses a unique executable name and a real (temporary) file, so the
checker's existence checks are genuine while the real PATH stays untouched.
Subprocess probing is always faked.
"""

from __future__ import annotations

import pytest

from core import executor
from core.dependency_checker import DependencyChecker, summarize
from core.models import ToolStatus
from tests.conftest import make_tool


def probe_result(stdout="", stderr="", code=0, error=None, timed_out=False):
    return executor.ProbeResult(
        argv=[],
        ok=code == 0 and not timed_out and error is None,
        exit_code=code,
        stdout=stdout,
        stderr=stderr,
        timed_out=timed_out,
        error=error,
        duration_ms=3,
    )


@pytest.fixture
def exe(tmp_path):
    """Create a real executable file and return its path."""

    def _make(name):
        path = tmp_path / "bin" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        path.chmod(0o755)
        return str(path)

    return _make


def checker_with(system, which_map, probe, version_timeout=5):
    def fake_which(name):
        return which_map.get(name)

    return DependencyChecker(
        system=system,
        settings={"version_probe_timeout_seconds": version_timeout},
        probe=probe,
        which=fake_which,
    )


def test_missing_tool_is_a_status_not_an_exception(fake_system):
    def probe(argv, timeout=10, env_extra=None):  # pragma: no cover - must not run
        raise AssertionError("no version probe should run for a missing tool")

    checker = checker_with(fake_system, {}, probe)
    report = checker.check_tool(make_tool(id="ghost", name="Ghost", executables=["esim-ghost-x"]))

    assert report.status is ToolStatus.NOT_INSTALLED
    assert report.path is None
    assert report.detected_version is None
    assert "No executable" in report.reason


def test_healthy_tool(fake_system, exe):
    path = exe("esim-demo-a")
    checker = checker_with(
        fake_system,
        {"esim-demo-a": path},
        lambda argv, timeout=10, env_extra=None: probe_result("demo 3.4.1\n"),
    )
    report = checker.check_tool(make_tool(executables=["esim-demo-a"]))

    assert report.status is ToolStatus.HEALTHY
    assert report.detected_version == "3.4.1"
    assert report.path == path
    assert report.probe_command is not None
    assert report.probe_command[0] == path


def test_below_recommended_version_is_update_available(fake_system, exe):
    path = exe("esim-demo-b")
    checker = checker_with(
        fake_system,
        {"esim-demo-b": path},
        lambda argv, timeout=10, env_extra=None: probe_result("demo 2.5.0\n"),
    )
    report = checker.check_tool(make_tool(executables=["esim-demo-b"]))
    assert report.status is ToolStatus.UPDATE_AVAILABLE
    assert "below the recommended" in report.reason
    assert report.status is not ToolStatus.INCOMPATIBLE


def test_incompatible_version(fake_system, exe):
    path = exe("esim-demo-c")
    checker = checker_with(
        fake_system,
        {"esim-demo-c": path},
        lambda argv, timeout=10, env_extra=None: probe_result("demo 1.4.0\n"),
    )
    report = checker.check_tool(make_tool(executables=["esim-demo-c"]))
    assert report.status is ToolStatus.INCOMPATIBLE


def test_minimum_policy_ignores_the_recommended_version(fake_system, exe):
    path = exe("esim-demo-min")
    checker = checker_with(
        fake_system,
        {"esim-demo-min": path},
        lambda argv, timeout=10, env_extra=None: probe_result("demo 2.5.0\n"),
    )
    report = checker.check_tool(
        make_tool(executables=["esim-demo-min"], version_policy="minimum")
    )
    assert report.status is ToolStatus.HEALTHY
    assert report.policy == "minimum"


def test_missing_optional_tool_is_optional_missing(fake_system):
    checker = checker_with(fake_system, {}, lambda argv, timeout=10, env_extra=None: probe_result())
    report = checker.check_tool(
        make_tool(id="optional-demo", executables=["esim-optional-x"], required=False)
    )
    assert report.status is ToolStatus.OPTIONAL_MISSING
    assert report.required is False
    assert "optional" in report.reason.lower()


def test_requires_admin_comes_from_the_adapter(fake_system):
    checker = checker_with(fake_system, {}, lambda argv, timeout=10, env_extra=None: probe_result())
    report = checker.check_tool(make_tool(executables=["esim-ghost-z"]))
    assert report.requires_admin is False


def test_version_unknown_when_output_has_no_version(fake_system, exe):
    path = exe("esim-demo-d")
    checker = checker_with(
        fake_system,
        {"esim-demo-d": path},
        lambda argv, timeout=10, env_extra=None: probe_result("demo build without numbers\n"),
    )
    report = checker.check_tool(make_tool(executables=["esim-demo-d"]))
    assert report.status is ToolStatus.VERSION_UNKNOWN


def test_detection_error_when_probe_cannot_run(fake_system, exe):
    path = exe("esim-demo-e")
    checker = checker_with(
        fake_system,
        {"esim-demo-e": path},
        lambda argv, timeout=10, env_extra=None: probe_result("", error="permission denied"),
    )
    report = checker.check_tool(make_tool(executables=["esim-demo-e"]))
    assert report.status is ToolStatus.DETECTION_ERROR
    assert "permission denied" in (report.error or "")


def test_detection_error_on_version_probe_timeout(fake_system, exe):
    path = exe("esim-demo-f")
    checker = checker_with(
        fake_system,
        {"esim-demo-f": path},
        lambda argv, timeout=10, env_extra=None: probe_result("", error="timed out", timed_out=True),
    )
    report = checker.check_tool(make_tool(executables=["esim-demo-f"]))
    assert report.status is ToolStatus.DETECTION_ERROR
    assert "timed out" in (report.error or "") or "timed out" in report.reason


def test_multiple_installations_and_path_override(fake_system, tmp_path):
    primary_dir = tmp_path / "a" / "bin"
    override_dir = tmp_path / "b" / "bin"
    primary_dir.mkdir(parents=True)
    override_dir.mkdir(parents=True)
    primary = primary_dir / "esim-demo-g"
    alternate = override_dir / "esim-demo-g"
    primary.write_text("#!/bin/sh\n", encoding="utf-8")
    alternate.write_text("#!/bin/sh\n", encoding="utf-8")
    primary.chmod(0o755)
    alternate.chmod(0o755)

    versions = {str(primary): "demo 3.4.1", str(alternate): "demo 2.1.0"}

    def probe(argv, timeout=10, env_extra=None):
        return probe_result(versions.get(argv[0], "demo 0.0.1"))

    checker = checker_with(fake_system, {"esim-demo-g": str(primary)}, probe)
    tool = make_tool(executables=["esim-demo-g"], path_override=str(alternate))
    report = checker.check_tool(tool)

    # The explicit override wins.
    assert report.path == str(alternate)
    assert report.detected_version == "2.1.0"

    installs = checker.installs_for(report)
    assert len(installs) >= 2
    detected = {install.path: install.version for install in installs}
    assert detected[str(primary)] == "3.4.1"
    assert detected[str(alternate)] == "2.1.0"


def test_broken_symlink_is_reported_but_does_not_crash(fake_system, tmp_path):
    link = tmp_path / "esim-demo-h"
    link.symlink_to(tmp_path / "missing-target")

    checker = checker_with(
        fake_system,
        {"esim-demo-h": str(link)},
        lambda argv, timeout=10, env_extra=None: probe_result(),
    )
    report = checker.check_tool(make_tool(executables=["esim-demo-h"]))

    assert report.status is ToolStatus.NOT_INSTALLED
    assert any(candidate.broken_symlink for candidate in report.candidates)
    assert "Broken symlink" in report.reason


def test_package_availability_comes_from_the_detected_manager(fake_system):
    checker = checker_with(fake_system, {}, lambda argv, timeout=10, env_extra=None: probe_result())
    report = checker.check_tool(make_tool(executables=["esim-ghost-y"]))
    assert report.manager == "homebrew"
    assert report.package_available is True


def test_missing_version_command_is_version_unknown(fake_system, exe):
    path = exe("esim-demo-i")
    checker = checker_with(
        fake_system,
        {"esim-demo-i": path},
        lambda argv, timeout=10, env_extra=None: probe_result("demo 9.9.9"),
    )
    report = checker.check_tool(make_tool(executables=["esim-demo-i"], version_command=None))
    assert report.status is ToolStatus.VERSION_UNKNOWN


def test_summarize_counts():
    from core.models import ToolReport

    reports = [
        ToolReport(tool_id="a", name="A", status=ToolStatus.HEALTHY),
        ToolReport(tool_id="b", name="B", status=ToolStatus.UPDATE_AVAILABLE),
        ToolReport(tool_id="c", name="C", status=ToolStatus.INCOMPATIBLE),
        ToolReport(tool_id="d", name="D", status=ToolStatus.NOT_INSTALLED),
        ToolReport(tool_id="e", name="E", status=ToolStatus.OPTIONAL_MISSING),
        ToolReport(tool_id="f", name="F", status=ToolStatus.VERSION_UNKNOWN),
        ToolReport(tool_id="g", name="G", status=ToolStatus.DETECTION_ERROR),
    ]
    summary = summarize(reports)
    assert summary["total"] == 7
    assert summary["healthy"] == 1
    assert summary["missing"] == 1
    assert summary["optional_missing"] == 1
    assert summary["update_available"] == 1
    assert summary["incompatible"] == 1
    assert summary["unknown"] == 1
    assert summary["errors"] == 1
    assert summary["installed"] == 4
    assert summary["needs_attention"] == 4
    assert "outdated" not in summary
