"""Regression tests for missing-tool messages.

A missing *required* tool must always use the standard missing-executable
sentence, never its configuration notes.  A missing *optional* tool keeps its
configured role description.  Platform-specific package information must come
from the manager detected for the simulated OS, and raw internal status codes
must never leak into a user-facing reason.

No test here touches the host: existence checks are answered by a fake
``which`` and version probing is never allowed to run.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from core.dependency_checker import DependencyChecker
from core.models import PackageManagerInfo, SystemInfo, ToolStatus

ROOT = Path(__file__).resolve().parents[1]
_CONFIG = json.loads((ROOT / "config" / "tools_config.json").read_text(encoding="utf-8"))
TOOLS = {tool["id"]: tool for tool in _CONFIG["tools"]}

STANDARD_MISSING = "No executable was found on PATH or in the well-known install locations."

# Status names used internally; none of them may reach a user-facing reason.
INTERNAL_CODES = (
    "NOT_INSTALLED",
    "OPTIONAL_MISSING",
    "PACKAGE_UNAVAILABLE",
    "PACKAGE_MANAGER_UNUSABLE",
    "NO_PACKAGE_MANAGER",
    "DETECTION_ERROR",
    "VERSION_UNKNOWN",
    "UPDATE_AVAILABLE",
    "INCOMPATIBLE",
    "COMMAND_REJECTED",
    "PRIVILEGE_FORBIDDEN",
)


def _never_probe(argv, timeout=10, env_extra=None):  # pragma: no cover - must not run
    raise AssertionError("a missing tool must not be version-probed")


@pytest.fixture(autouse=True)
def _isolated_candidate_scan(monkeypatch):
    """Never consult the host's real PATH or well-known install directories.

    Without this, a machine that happens to have KiCad or GHDL installed would
    turn these missing-tool tests into host-dependent failures.  monkeypatch
    restores the original method automatically after each test.
    """

    monkeypatch.setattr(DependencyChecker, "scan_candidates", lambda self, tool_cfg: [])


def checker_for(system):
    return DependencyChecker(
        system=system,
        settings={"version_probe_timeout_seconds": 5},
        probe=_never_probe,
        which=lambda name: None,
    )


def _manager(manager_id, executable, display):
    return PackageManagerInfo(
        id=manager_id,
        display_name=display,
        executable=executable,
        available=True,
        version="1.0.0",
        path="/usr/bin/" + executable,
        native_for_os=True,
        requires_admin=manager_id in ("apt", "dnf", "winget", "chocolatey"),
        functional=True,
        functional_reason="Version probe succeeded.",
    )


def _system(os_family, os_name, preferred, managers):
    return SystemInfo(
        os_family=os_family,
        os_name=os_name,
        os_version="1.0",
        os_build="",
        kernel="test",
        arch="x86_64",
        arch_raw="x86_64",
        python_version="3.11.0",
        is_rosetta=False,
        distro_id="",
        managers=managers,
        preferred_manager=preferred,
        detected_at="2026-01-01T00:00:00Z",
    )


@pytest.fixture
def macos_system():
    return _system(
        "macos",
        "macOS",
        "homebrew",
        [_manager("homebrew", "brew", "Homebrew"), _manager("apt", "apt-get", "APT")],
    )


@pytest.fixture
def linux_system():
    return _system(
        "linux",
        "Ubuntu 24.04",
        "apt",
        [_manager("apt", "apt-get", "APT (Debian/Ubuntu)"), _manager("dnf", "dnf", "DNF")],
    )


@pytest.fixture
def windows_system():
    return _system(
        "windows",
        "Windows 11",
        "winget",
        [
            _manager("winget", "winget", "winget"),
            _manager("chocolatey", "choco", "Chocolatey"),
        ],
    )


def test_missing_required_kicad_uses_the_standard_message(macos_system):
    report = checker_for(macos_system).check_tool(TOOLS["kicad"])
    assert report.status is ToolStatus.NOT_INSTALLED
    assert report.required is True
    assert report.reason == STANDARD_MISSING


def test_missing_required_ngspice_uses_the_standard_message(macos_system):
    report = checker_for(macos_system).check_tool(TOOLS["ngspice"])
    assert report.status is ToolStatus.NOT_INSTALLED
    assert report.reason == STANDARD_MISSING


def test_required_tools_never_use_configuration_notes_as_reason(macos_system):
    checker = checker_for(macos_system)
    for tool_id in ("kicad", "ngspice"):
        notes = TOOLS[tool_id]["notes"]
        assert notes, "the fixture configuration should carry notes for this test"
        report = checker.check_tool(TOOLS[tool_id])
        assert report.notes == notes
        assert notes not in report.reason
        assert report.reason == STANDARD_MISSING


def test_missing_optional_ghdl_keeps_its_role_description(macos_system):
    report = checker_for(macos_system).check_tool(TOOLS["ghdl"])
    assert report.status is ToolStatus.OPTIONAL_MISSING
    assert report.required is False
    assert report.reason == TOOLS["ghdl"]["notes"]
    assert "VHDL" in report.reason
    assert "NGHDL" in report.reason


def test_missing_optional_verilator_keeps_its_role_description(macos_system):
    report = checker_for(macos_system).check_tool(TOOLS["verilator"])
    assert report.status is ToolStatus.OPTIONAL_MISSING
    assert report.required is False
    assert report.reason == TOOLS["verilator"]["notes"]
    assert "Verilog" in report.reason
    assert "NgVeri" in report.reason


def test_package_manager_matches_the_simulated_operating_system(
    macos_system, linux_system, windows_system
):
    cases = (
        (macos_system, "homebrew", ("winget", "chocolatey", "apt", "dnf")),
        (linux_system, "apt", ("winget", "chocolatey", "homebrew")),
        (windows_system, "winget", ("homebrew", "apt", "dnf")),
    )
    for system, expected_manager, foreign_managers in cases:
        checker = checker_for(system)
        for tool_id in TOOLS:
            report = checker.check_tool(TOOLS[tool_id])
            if tool_id in ("verilator", "ghdl", "ngspice") and expected_manager == "winget":
                # These tools publish no winget package, but the manager still
                # identifies the simulated platform.
                assert report.manager == "winget"
            else:
                assert report.manager == expected_manager
            for foreign in foreign_managers:
                assert foreign not in report.reason.lower(), (
                    "%s mentions %s on %s" % (tool_id, foreign, system.os_name)
                )

    # Ngspice is the documented exception: it has no winget package.
    ngspice = checker_for(windows_system).check_tool(TOOLS["ngspice"])
    assert ngspice.package_available is False
    assert ngspice.reason == STANDARD_MISSING


def test_user_facing_reasons_never_expose_internal_codes(macos_system):
    checker = checker_for(macos_system)
    for tool_id, tool in TOOLS.items():
        report = checker.check_tool(tool)
        for code in INTERNAL_CODES:
            assert code not in report.reason, "%s leaked %s" % (tool_id, code)
            assert code not in report.notes, "%s notes leaked %s" % (tool_id, code)
        assert not re.search(r"\b[A-Z][A-Z0-9]*_[A-Z0-9_]+\b", report.reason), report.reason
