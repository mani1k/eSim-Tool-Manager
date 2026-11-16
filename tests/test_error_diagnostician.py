"""Tests for the rule-based error diagnostician."""

from __future__ import annotations

import pytest

from core.error_diagnostician import diagnose, diagnose_result, known_categories
from core.models import ErrorCategory, ExecutionResult, Severity


@pytest.mark.parametrize(
    "text,expected",
    [
        ("Bad CPU type in executable", ErrorCategory.ARCHITECTURE_INCOMPATIBLE),
        ("Error: incompatible architecture (have 'x86_64', need 'arm64')", ErrorCategory.ARCHITECTURE_INCOMPATIBLE),
        ("Permission denied @ rb_sysopen - /opt/homebrew/Library/Taps", ErrorCategory.PERMISSION_DENIED),
        ("E: This command must be run as root.", ErrorCategory.PERMISSION_DENIED),
        ("curl: (6) Could not resolve host: formulae.brew.sh", ErrorCategory.NETWORK_FAILURE),
        ("Failed to download resource; connection timed out", ErrorCategory.NETWORK_FAILURE),
        ("E: Unable to locate package kicad", ErrorCategory.REPOSITORY_ERROR),
        ("error: tap 'homebrew/cask' not found", ErrorCategory.REPOSITORY_ERROR),
        ("dpkg: error: python3 conflicts with python3-minimal", ErrorCategory.DEPENDENCY_CONFLICT),
        ("Error: No available formula with the name 'ghdl'", ErrorCategory.PACKAGE_UNAVAILABLE),
        ("bash: ghdl: command not found", ErrorCategory.COMMAND_NOT_FOUND),
        ("package requires version >= 5.0", ErrorCategory.VERSION_MISMATCH),
        ("write error: No space left on device", ErrorCategory.DISK_SPACE),
    ],
)
def test_rules_map_output_to_categories(text, expected):
    diagnosis = diagnose(stderr=text, exit_code=1, tool_id="demo", tool_name="Demo", manager="homebrew")
    assert diagnosis.category is expected
    assert diagnosis.original_message == text
    assert diagnosis.likely_cause
    assert diagnosis.suggested_resolution


def test_rule_priority_is_deterministic():
    text = "Permission denied; also bash: demo: command not found"
    diagnosis = diagnose(stderr=text, exit_code=1)
    assert diagnosis.category is ErrorCategory.PERMISSION_DENIED
    assert diagnosis.matched_rule == "permission"


def test_timeout_short_circuits_text_rules():
    diagnosis = diagnose(stderr="Permission denied", exit_code=None, timed_out=True)
    assert diagnosis.category is ErrorCategory.TIMEOUT
    assert diagnosis.matched_rule == "timeout"
    assert any("timeout" in step.lower() for step in diagnosis.suggested_resolution)


def test_unknown_failure_still_returns_guidance():
    diagnosis = diagnose(stderr="something odd happened", exit_code=7)
    assert diagnosis.category is ErrorCategory.UNKNOWN
    assert diagnosis.exit_code == 7
    assert diagnosis.suggested_resolution
    assert diagnosis.summary


def test_no_error_reports_info_severity():
    diagnosis = diagnose(stderr="", stdout="ok", exit_code=0)
    assert diagnosis.severity is Severity.INFO
    assert diagnosis.summary == "No failure detected"


def test_command_and_context_are_preserved():
    diagnosis = diagnose(
        stderr="E: This command must be run as root.",
        exit_code=100,
        tool_id="kicad",
        tool_name="KiCad",
        manager="apt",
        command=["apt-get", "install", "-y", "kicad"],
    )
    assert diagnosis.tool_id == "kicad"
    assert diagnosis.tool_name == "KiCad"
    assert diagnosis.manager == "apt"
    assert diagnosis.command == ["apt-get", "install", "-y", "kicad"]
    assert "kicad" in diagnosis.likely_cause.lower() or "privilege" in diagnosis.likely_cause.lower()


def test_resolution_templates_are_expanded():
    diagnosis = diagnose(
        stderr="Error: No available formula with the name 'x'",
        exit_code=1,
        tool_name="Ngspice",
        manager="homebrew",
        command=["brew", "install", "ngspice"],
    )
    joined = " ".join(diagnosis.suggested_resolution)
    assert "Ngspice" in joined or "ngspice" in joined
    assert "homebrew" in joined.lower()


def test_diagnose_result_wrapper_uses_execution_result():
    result = ExecutionResult(
        step=1,
        argv=["brew", "install", "demo"],
        mode="live",
        executed=True,
        exit_code=1,
        stderr="Error: No available formula with the name 'demo'",
    )
    diagnosis = diagnose_result(result, tool_id="demo", tool_name="Demo", manager="homebrew")
    assert diagnosis.category is ErrorCategory.PACKAGE_UNAVAILABLE
    assert diagnosis.exit_code == 1
    assert diagnosis.command == ["brew", "install", "demo"]


def test_diagnose_result_handles_timeout_flag():
    result = ExecutionResult(step=1, argv=["brew", "install", "demo"], executed=True, timed_out=True)
    assert diagnose_result(result).category is ErrorCategory.TIMEOUT


def test_known_categories_documents_the_rule_table():
    table = known_categories()
    categories = {entry["category"] for entry in table}
    for expected in (
        "COMMAND_NOT_FOUND",
        "PERMISSION_DENIED",
        "PACKAGE_UNAVAILABLE",
        "NETWORK_FAILURE",
        "DEPENDENCY_CONFLICT",
        "VERSION_MISMATCH",
        "REPOSITORY_ERROR",
        "ARCHITECTURE_INCOMPATIBLE",
        "DISK_SPACE",
    ):
        assert expected in categories
    assert all(entry["patterns"] for entry in table)
