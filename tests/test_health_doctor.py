"""Tests for the read-only health doctor."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from core import executor
from core.health_doctor import HealthDoctor
from core.models import (
    Finding,
    InstallCandidate,
    Severity,
    SystemInfo,
    ToolReport,
    ToolStatus,
)
from tests.conftest import make_config, make_tool


class StubChecker:
    def __init__(self, system, installs=None):
        self._system = system
        self._installs = installs or {}

    @property
    def system(self):
        return self._system

    def check_all(self, tools):
        return []

    def installs_for(self, report):
        return self._installs.get(report.tool_id, [])


def doctor_for(system, installs=None, probe=None):
    return HealthDoctor(checker=StubChecker(system, installs), probe=probe)


def report(tool_id="demo", name="Demo", status=ToolStatus.NOT_INSTALLED, required=True, **kwargs):
    return ToolReport(
        tool_id=tool_id,
        name=name,
        status=status,
        required=required,
        category="test",
        checked_at="2026-01-01T00:00:00Z",
        **kwargs
    )


def ids(health):
    return [finding.id for finding in health.findings]


def test_missing_required_tool_is_critical(fake_system):
    health = doctor_for(fake_system).diagnose(make_config(), reports=[report()], system=fake_system)
    assert "H1" in ids(health)
    finding = next(item for item in health.findings if item.id == "H1")
    assert finding.severity is Severity.CRITICAL
    assert "Homebrew" in finding.remediation
    assert "brew install demo" in " ".join(finding.evidence)
    assert health.score < 100


def test_missing_optional_tool_is_informational(fake_system):
    document = make_config(tools=[make_tool(required=False)])
    health = doctor_for(fake_system).diagnose(
        document, reports=[report(required=False)], system=fake_system
    )
    finding = next(item for item in health.findings if item.id == "H1")
    assert finding.severity is Severity.INFO
    assert finding.severity is not Severity.CRITICAL


def test_optional_tools_do_not_affect_the_required_availability_component(fake_system):
    document = make_config(
        tools=[
            make_tool(id="demo", required=True),
            make_tool(id="extra", required=False),
        ]
    )
    reports = [
        report(tool_id="demo", status=ToolStatus.HEALTHY, detected_version="3.4.1"),
        report(tool_id="extra", required=False, status=ToolStatus.OPTIONAL_MISSING),
    ]
    health = doctor_for(fake_system).diagnose(document, reports=reports, system=fake_system)
    availability = next(item for item in health.components if item.id == "required_availability")
    assert availability.ratio == 1.0
    assert "excluded from scoring" in availability.detail


def test_score_components_are_weighted_and_explained(fake_system):
    health = doctor_for(fake_system).diagnose(make_config(), reports=[report()], system=fake_system)
    assert [component.id for component in health.components] == [
        "required_availability",
        "version_compatibility",
        "dependency_integrity",
        "executable_accessibility",
        "configuration_validity",
    ]
    assert sum(component.weight for component in health.components) == 100
    for component in health.components:
        assert component.detail
        assert 0 <= component.ratio <= 1
        assert component.points == round(component.weight * component.ratio, 1)
    assert health.score == round(sum(component.points for component in health.components))


def test_no_package_manager_is_an_error():
    bare = SystemInfo(
        os_family="linux",
        os_name="Minimal Linux",
        os_version="1.0",
        arch="x86_64",
        arch_raw="x86_64",
        managers=[],
        preferred_manager=None,
    )
    health = doctor_for(bare).diagnose(make_config(), reports=[], system=bare)
    assert "H6" in ids(health)
    finding = next(item for item in health.findings if item.id == "H6")
    assert finding.severity is Severity.ERROR


def test_broken_symlink_is_reported(fake_system):
    broken = InstallCandidate(path="/usr/local/bin/demo", broken_symlink=True, exists=False, is_symlink=True)
    health = doctor_for(fake_system).diagnose(
        make_config(),
        reports=[report(status=ToolStatus.HEALTHY, candidates=[broken])],
        system=fake_system,
    )
    assert "H2" in ids(health)
    finding = next(item for item in health.findings if item.id == "H2")
    assert "/usr/local/bin/demo" in finding.evidence


def test_multiple_versions_produce_h4(fake_system):
    primary = InstallCandidate(path="/opt/homebrew/bin/demo", real_path="/opt/homebrew/Cellar/demo/3.4.1/bin/demo", exists=True, version="3.4.1")
    other = InstallCandidate(path="/usr/local/bin/demo", real_path="/usr/local/Cellar/demo/2.1.0/bin/demo", exists=True, version="2.1.0")
    checker_installs = {"demo": [primary, other]}
    health = doctor_for(fake_system, installs=checker_installs).diagnose(
        make_config(),
        reports=[report(status=ToolStatus.HEALTHY, path=primary.path, detected_version="3.4.1")],
        system=fake_system,
    )
    assert "H4" in ids(health)


def test_path_conflict_without_version_difference_produces_h3(fake_system):
    one = InstallCandidate(path="/opt/homebrew/bin/demo", real_path="/opt/homebrew/bin/demo", exists=True, version="3.4.1")
    two = InstallCandidate(path="/usr/local/bin/demo", real_path="/usr/local/bin/demo", exists=True, version="3.4.1")
    health = doctor_for(fake_system, installs={"demo": [one, two]}).diagnose(
        make_config(),
        reports=[report(status=ToolStatus.HEALTHY, path=one.path, detected_version="3.4.1")],
        system=fake_system,
    )
    assert "H3" in ids(health)


def test_missing_environment_directory_is_reported(fake_system, monkeypatch):
    monkeypatch.setenv("PYTHONPATH", "/definitely/missing/esim-path")
    health = doctor_for(fake_system).diagnose(make_config(), reports=[], system=fake_system)
    findings = [item for item in health.findings if item.id == "H5"]
    assert findings
    assert any(
        "PYTHONPATH" in evidence for finding in findings for evidence in finding.evidence
    )


def test_required_environment_variable_is_reported(fake_system, monkeypatch):
    monkeypatch.delenv("NGSPICE_INPUT_DIR", raising=False)
    document = make_config()
    document["environment"]["expected_env"] = {
        "NGSPICE_INPUT_DIR": {"required": True, "description": "ngspice input directory"}
    }
    health = doctor_for(fake_system).diagnose(document, reports=[], system=fake_system)
    assert any(
        "NGSPICE_INPUT_DIR" in evidence
        for finding in health.findings
        if finding.id == "H5"
        for evidence in finding.evidence
    )


def test_unreadable_path_entry_is_reported(fake_system):
    document = make_config()
    document["environment"]["PATH_PREPEND"] = ["/definitely/not/here"]
    health = doctor_for(fake_system).diagnose(document, reports=[], system=fake_system)
    assert any("PATH entries do not exist" in finding.title for finding in health.findings)


def test_architecture_mismatch_is_detected(fake_system, tmp_path, monkeypatch):
    binary = tmp_path / "demo"
    binary.write_text("#!/bin/sh\n", encoding="utf-8")
    binary.chmod(0o755)

    monkeypatch.setattr("core.health_doctor.executor.is_available", lambda name: True)
    monkeypatch.setattr(
        "core.health_doctor.executor.probe_argv",
        lambda argv, timeout=10, env_extra=None: executor.ProbeResult(
            argv=list(argv), ok=True, exit_code=0, stdout="Mach-O 64-bit executable x86_64\n"
        ),
    )
    health = doctor_for(fake_system).diagnose(
        make_config(),
        reports=[report(status=ToolStatus.HEALTHY, path=str(binary), real_path=str(binary))],
        system=fake_system,
    )
    assert "H8" in ids(health)
    finding = next(item for item in health.findings if item.id == "H8")
    assert finding.severity is Severity.WARNING


def test_findings_are_sorted_by_severity(fake_system):
    broken = InstallCandidate(path="/usr/local/bin/demo", broken_symlink=True, exists=False, is_symlink=True)
    health = doctor_for(fake_system).diagnose(
        make_config(),
        reports=[report(required=True, candidates=[broken])],
        system=fake_system,
    )
    ranks = {"CRITICAL": 4, "ERROR": 3, "WARNING": 2, "INFO": 1}
    values = [ranks[finding.severity.value] for finding in health.findings]
    assert values == sorted(values, reverse=True)


def test_score_is_bounded_and_zero_floor():
    bare = SystemInfo(
        os_family="linux",
        os_name="Minimal",
        os_version="1",
        arch="x86_64",
        arch_raw="x86_64",
        managers=[],
        preferred_manager=None,
    )
    health = doctor_for(bare).diagnose(make_config(), reports=[], system=bare)
    assert 0 <= health.score <= 100
    assert health.checks_run >= 8
    assert health.score < 100, "a host with nothing installed cannot score 100"


def test_minimum_version_policy_is_scored_as_healthy(fake_system):
    document = make_config(tools=[make_tool(version_policy="minimum")])
    reports = [report(status=ToolStatus.HEALTHY, detected_version="2.1.0")]
    health = doctor_for(fake_system).diagnose(document, reports=reports, system=fake_system)
    version = next(item for item in health.components if item.id == "version_compatibility")
    assert version.ratio == 1.0


def test_update_available_reduces_compatibility_credit(fake_system):
    reports = [report(status=ToolStatus.UPDATE_AVAILABLE, detected_version="2.5.0")]
    health = doctor_for(fake_system).diagnose(make_config(), reports=reports, system=fake_system)
    version = next(item for item in health.components if item.id == "version_compatibility")
    assert version.ratio == 0.6
