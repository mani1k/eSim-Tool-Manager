"""Tests for version parsing and comparison."""

from __future__ import annotations

import pytest

from core.models import ToolStatus
from core.version_manager import (
    classify,
    compare,
    describe_requirement,
    explain,
    extract_version,
    is_at_least,
    parse_version,
    satisfies,
)


@pytest.mark.parametrize(
    "raw,parts",
    [
        ("8.0.4", (8, 0, 4)),
        ("v1.2", (1, 2)),
        ("Python 3.9.6", (3, 9, 6)),
        ("ngspice-42", (42,)),
        ("1:6.2", (6, 2)),
        ("8.0.0_1", (8, 0, 0)),
        ("Verilator 5.020 2024-01-01", (5, 20)),
        ("git version 2.43.0 (Apple Git-154)", (2, 43, 0)),
    ],
)
def test_parse_version_extracts_numeric_parts(raw, parts):
    parsed = parse_version(raw)
    assert parsed is not None
    assert parsed.parts == parts


@pytest.mark.parametrize("raw", [None, "", "   ", "no digits here", "version unknown"])
def test_parse_version_returns_none_when_unparseable(raw):
    assert parse_version(raw) is None


def test_comparison_pads_missing_components():
    assert compare("1.2", "1.2.0") == 0
    assert compare("1.2.0", "1.2") == 0
    assert compare("1.2", "1.10") == -1
    assert compare("2.0", "1.9.9") == 1


def test_comparison_is_none_for_unparseable_input():
    assert compare(None, "1.0") is None
    assert compare("1.0", "banana") is None


def test_prerelease_sorts_before_release():
    assert compare("1.0.0-rc1", "1.0.0") == -1
    assert compare("1.0.0", "1.0.0-rc1") == 1
    assert parse_version("1.0.0-rc1").prerelease == "rc1"


def test_classify_statuses():
    assert classify("3.4.1", "2.0.0", "3.0.0") is ToolStatus.HEALTHY
    assert classify("2.5.0", "2.0.0", "3.0.0") is ToolStatus.UPDATE_AVAILABLE
    assert classify("1.0.0", "2.0.0", "3.0.0") is ToolStatus.INCOMPATIBLE
    assert classify("9.0.0", "2.0.0", None) is ToolStatus.HEALTHY
    assert classify(None, "2.0.0", "3.0.0") is ToolStatus.VERSION_UNKNOWN
    assert classify("garbage", "2.0.0", "3.0.0") is ToolStatus.VERSION_UNKNOWN


def test_minimum_policy_treats_recommended_as_advisory():
    assert classify("2.5.0", "2.0.0", "3.0.0", "minimum") is ToolStatus.HEALTHY
    assert classify("2.5.0", "2.0.0", "3.0.0", "recommended") is ToolStatus.UPDATE_AVAILABLE
    assert classify("1.9.0", "2.0.0", "3.0.0", "minimum") is ToolStatus.INCOMPATIBLE


def test_verilator_style_numeric_comparison():
    # 4.200 is *newer* than 4.100 and older than 5.0, although 4.200 < 4.3 as floats.
    assert compare("4.200", "4.100") == 1
    assert compare("4.200", "5.0") == -1
    # Python 3.9.6 is older than the recommended 3.11.0 even though 9 > 11 as strings.
    assert compare("3.9.6", "3.11.0") == -1
    assert compare("3.9.6", "3.8.0") == 1
    assert classify("3.9.6", "3.8.0", "3.11.0") is ToolStatus.UPDATE_AVAILABLE
    assert classify("3.9.6", "3.8.0", "3.11.0", "minimum") is ToolStatus.HEALTHY
    assert classify("4.200", "4.100", "5.0") is ToolStatus.UPDATE_AVAILABLE
    assert classify("4.200", "4.200", "5.0") is ToolStatus.UPDATE_AVAILABLE
    assert classify("5.0", "4.200", "5.0") is ToolStatus.HEALTHY


def test_classify_without_requirements_is_healthy_when_parseable():
    assert classify("0.1", None, None) is ToolStatus.HEALTHY


def test_extract_version_with_explicit_pattern():
    output = "git version 2.43.0 (Apple Git-154)"
    assert extract_version(output, r"git version (\d+(?:\.\d+)+)") == "2.43.0"


def test_extract_version_falls_back_to_first_numeric_run():
    assert extract_version("******\n** ngspice-42 : circuit simulator\n") == "42"


def test_extract_version_returns_none_without_match():
    assert extract_version("no version at all", r"demo (\d+)") is None
    assert extract_version("", None) is None


def test_extract_version_ignores_invalid_regex():
    assert extract_version("demo 1.2.3", "([unclosed") is None


def test_satisfies_and_is_at_least():
    assert satisfies("3.0.0", "2.0.0") is True
    assert satisfies("1.9.9", "2.0.0") is False
    assert is_at_least(None, "2.0.0") is None


def test_describe_requirement_and_explain():
    assert describe_requirement("7.0.0", "8.0.0") == "min 7.0.0, recommended 8.0.0"
    assert "below the minimum" in explain(ToolStatus.INCOMPATIBLE, "1.0", "2.0", "3.0")
    assert "recommended" in explain(ToolStatus.UPDATE_AVAILABLE, "2.5", "2.0", "3.0")
    assert "update is available" in explain(ToolStatus.UPDATE_AVAILABLE, "2.5", "2.0", "3.0")
    assert explain(ToolStatus.NOT_INSTALLED, None, None, None)
    assert "optional" in explain(ToolStatus.OPTIONAL_MISSING, None, None, None)
